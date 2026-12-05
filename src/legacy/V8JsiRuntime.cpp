// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.
#include "V8JsiRuntime_impl.h"

#include "libplatform/libplatform.h"
#include "v8.h"

#include "IsolateData.h"
#include "MurmurHash.h"
#include "node-api/js_native_api.h"
#include "node-api/js_native_api_v8.h"
#include "public/ScriptStore.h"

#include "node-api/util-inl.h"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <functional>
#include <list>
#include <locale>
#include <mutex>
#include <sstream>

using namespace facebook;

namespace v8runtime {

thread_local std::weak_ptr<v8::Isolate> V8Runtime::tls_isolate_;
thread_local const V8Runtime *V8Runtime::tls_entered_runtime_{nullptr};

struct ContextEmbedderIndex {
  constexpr static int Runtime = 0;
  constexpr static int ContextTag = 1;
};

/*static*/ std::mutex V8PlatformHolder::mutex_s_;
/*static*/ v8::Platform *V8PlatformHolder::platform_s_{nullptr};
/*static*/ bool V8PlatformHolder::is_initialized_s_{false};
/*static*/ bool V8PlatformHolder::is_disposed_s_{false};

#ifdef V8JSI_CET_STARTUP_CHECK
namespace {
// Mirrors V8's UserShadowStackEnabled() in base/platform/platform-win32.cc.
// Resolve both queries dynamically on desktop: our sources target an older _WIN32_WINNT.
bool UserShadowStackEnabled() {
#if defined(WINAPI_FAMILY) && !WINAPI_FAMILY_PARTITION(WINAPI_PARTITION_DESKTOP)
  PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY policy{};
  return ::GetProcessMitigationPolicy(
             GetCurrentProcess(), ProcessUserShadowStackPolicy, &policy, sizeof(policy)) &&
      policy.EnableUserShadowStack;
#else
  using QueryCet = BOOL(WINAPI*)(DWORD);
  using QueryPolicy = BOOL(WINAPI*)(HANDLE, PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);
  const auto kernel = GetModuleHandleW(L"kernel32.dll");
  const auto available = reinterpret_cast<QueryCet>(
      GetProcAddress(kernel, "IsUserCetAvailableInEnvironment"));
  const auto query = reinterpret_cast<QueryPolicy>(
      GetProcAddress(kernel, "GetProcessMitigationPolicy"));
  if (!available || !query || !available(0)) // USER_CET_ENVIRONMENT_WIN32_PROCESS
    return false;
  PROCESS_MITIGATION_USER_SHADOW_STACK_POLICY policy{};
  return query(GetCurrentProcess(), ProcessUserShadowStackPolicy, &policy, sizeof(policy)) &&
      policy.EnableUserShadowStack;
#endif
}
} // namespace
#endif

#if defined(WINAPI_FAMILY) && !WINAPI_FAMILY_PARTITION(WINAPI_PARTITION_DESKTOP)
namespace {
// UWP AppContainer processes without the codeGeneration capability deny
// executable page promotion via VirtualProtectFromApp. Probe once before V8
// initializes so apps without codeGeneration gracefully run in --jitless mode
// instead of failing code-range allocation, while apps with codeGeneration get
// full JIT parity with Win32.
bool CanGenerateDynamicCodeInApp() {
  void *probe = ::VirtualAllocFromApp(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (!probe) {
    return false;
  }
  ULONG old_protect = 0;
  const bool can_exec =
      ::VirtualProtectFromApp(probe, 4096, PAGE_EXECUTE_READWRITE, &old_protect) != FALSE;
  ::VirtualFree(probe, 0, MEM_RELEASE);
  return can_exec;
}
} // namespace
#endif

// v8-jsi security: process defaults precede the first runtime's caller flags.
void V8PlatformHolder::applyProcessFlagDefaults() {
  static bool applied = false; // Guarded by mutex_s_, just like initialization.
  if (applied) return;
  applied = true;
#ifdef V8JSI_CET_STARTUP_CHECK
  if (!UserShadowStackEnabled())
    v8::V8::SetFlagsFromString("--no-cet-compatible");
#endif
#if defined(WINAPI_FAMILY) && !WINAPI_FAMILY_PARTITION(WINAPI_PARTITION_DESKTOP)
  if (!CanGenerateDynamicCodeInApp())
    v8::V8::SetFlagsFromString("--jitless");
#endif
}

// String utilities
std::string JSStringToSTLString(v8::Isolate *isolate, v8::Local<v8::String> string) {
  // V8 14.6: string writes take an explicit capacity and do not append a terminator.
  size_t utfLen = string->Utf8LengthV2(isolate);
  std::string result;
  result.resize(utfLen);
  string->WriteUtf8V2(isolate, result.data(), utfLen);
  return result;
}

std::u16string JSStringToStlU16String(v8::Isolate *isolate, v8::Local<v8::String> string) {
  int utf16Len = string->Length();
  std::u16string result(utf16Len, '\0');
  // V8 14.6: WriteV2 writes exactly the requested UTF-16 range.
  string->WriteV2(isolate, 0, utf16Len, reinterpret_cast<uint16_t *>(result.data()));
  return result;
}

namespace {

// Extracts a C string from a V8 Utf8Value.
const char *ToCString(const v8::String::Utf8Value &value) {
  return *value ? *value : "<string conversion failed>";
}
} // namespace

/*static*/ int const V8Runtime::RuntimeContextTag = 0x7e7f75;
/*static*/ void *const V8Runtime::RuntimeContextTagPtr =
    const_cast<void *>(static_cast<const void *>(&V8Runtime::RuntimeContextTag));

void V8Runtime::AddHostObjectLifetimeTracker(std::unique_ptr<HostObjectLifetimeTracker> hostObjectLifetimeTracker) {
  hostObjectLifetimeTracker->Track();
  host_object_lifetime_tracker_list_.push_back(std::move(hostObjectLifetimeTracker));
}

namespace {

class FunctionTask final : public JSITask {
 public:
  explicit FunctionTask(std::function<void()> task) : task_(std::move(task)) {}
  void run() override {
    task_();
  }

 private:
  std::function<void()> task_;
};

} // namespace

void V8Runtime::ScheduleHostObjectRelease(HostObjectLifetimeTracker *tracker) noexcept {
  // Called inside the GC: only move the tracker and queue its release.
  collected_host_object_trackers_.push_back(host_object_lifetime_tracker_list_.remove(tracker));
  if (host_object_release_posted_) return;
  host_object_release_posted_ = true;
  runtime_task_runner_->postTask(std::make_unique<FunctionTask>([this] {
    IsolateLocker isolate_locker(this);
    ReleaseCollectedHostObjects();
  }));
}

void V8Runtime::ReleaseCollectedHostObjects() {
  // Captures released below can reenter this function. Nested calls leave the
  // queue to this loop, so a batch cannot recurse once per tracker.
  if (releasing_host_objects_) return;
  struct ReleaseScope {
    bool &releasing;
    explicit ReleaseScope(bool &releasing) noexcept : releasing(releasing) {
      releasing = true;
    }
    ~ReleaseScope() {
      releasing = false;
    }
  } releaseScope{releasing_host_objects_};

  host_object_release_posted_ = false;
  while (!collected_host_object_trackers_.empty()) {
    // Unlink before releasing captures: their destructors can reenter the runtime.
    auto tracker = collected_host_object_trackers_.pop_front();
  }
}

/*static */ void V8Runtime::OnMessage(v8::Local<v8::Message> message, v8::Local<v8::Value> error) {
  v8::Isolate *isolate = v8::Isolate::GetCurrent();

  v8::String::Utf8Value msg(isolate, message->Get());
  v8::String::Utf8Value source_line(isolate, message->GetSourceLine(isolate->GetCurrentContext()).ToLocalChecked());

#ifdef _WIN32
  TRACEV8RUNTIME_VERBOSE(
      "V8::MessageFrom",
      TraceLoggingString(*msg, "message"),
      TraceLoggingString(*source_line, "source_line"),
      TraceLoggingInt32(message->GetLineNumber(isolate->GetCurrentContext()).ToChecked(), "Line"),
      TraceLoggingInt32(message->GetStartPosition(), "StartPos"),
      TraceLoggingInt32(message->GetEndPosition(), "EndPos"),
      TraceLoggingInt32(message->ErrorLevel(), "ErrorLevel"),
      TraceLoggingInt32(message->GetStartColumn(), "StartCol"),
      TraceLoggingInt32(message->GetEndColumn(), "EndCol"));
#endif
}

size_t V8Runtime::NearHeapLimitCallback(void *raw_state, size_t current_heap_limit, size_t initial_heap_limit) {
#ifdef _WIN32
  TRACEV8RUNTIME_VERBOSE(
      "V8::NearHeapLimitCallback",
      TraceLoggingInt64(current_heap_limit, "current_heap_limit"),
      TraceLoggingInt64(initial_heap_limit, "initial_heap_limit"));
#endif
  // Add 5MB.
  return current_heap_limit + 5 * 1024 * 1024;
}

static std::string GCTypeToString(std::string &prefix, v8::GCType type, v8::GCCallbackFlags gcflags) {
  switch (type) {
    case v8::GCType::kGCTypeScavenge:
      prefix += ",Scavenge ";
      break;
    case v8::GCType::kGCTypeIncrementalMarking:
      prefix += ",IncrementalMarking";
      break;
    case v8::GCType::kGCTypeMarkSweepCompact:
      prefix += ",MarkSweepCompact";
      break;
    case v8::GCType::kGCTypeProcessWeakCallbacks:
      prefix += ",ProcessWeakCallbacks";
      break;
    default:
      prefix += ",";
      prefix += std::to_string(type);
  }

  switch (gcflags) {
    case v8::GCCallbackFlags::kGCCallbackFlagCollectAllAvailableGarbage:
      prefix += ",AllGarbage";
      break;
    case v8::GCCallbackFlags::kGCCallbackFlagCollectAllExternalMemory:
      prefix += ",AllExternalMemory";
      break;
    case v8::GCCallbackFlags::kGCCallbackFlagConstructRetainedObjectInfos:
      prefix += ",ConstructRetainedObjectInfos";
      break;
    case v8::GCCallbackFlags::kGCCallbackFlagForced:
      prefix += ",Forces";
      break;
    case v8::GCCallbackFlags::kGCCallbackFlagSynchronousPhantomCallbackProcessing:
      prefix += ",SynchronousPhantomCallbackProcessing";
      break;
    case v8::GCCallbackFlags::kGCCallbackScheduleIdleGarbageCollection:
      prefix += ",ScheduleIdleGarbageCollection";
      break;
    default:
      prefix += ",";
      prefix += std::to_string(type);
  }

  return prefix;
}

void V8Runtime::GCPrologueCallback(v8::Isolate *isolate, v8::GCType type, v8::GCCallbackFlags flags) {
  std::string prefix("GCPrologue");
  std::string gcTypeString = GCTypeToString(prefix, type, flags);
  TRACEV8RUNTIME_VERBOSE("V8::GCPrologueCallback", TraceLoggingString(gcTypeString.c_str(), "GCType"));
}

void V8Runtime::GCEpilogueCallback(v8::Isolate *isolate, v8::GCType type, v8::GCCallbackFlags flags) {
  std::string prefix("GCEpilogue");
  std::string gcTypeString = GCTypeToString(prefix, type, flags);
  TRACEV8RUNTIME_VERBOSE("V8::GCEpilogueCallback", TraceLoggingString(gcTypeString.c_str(), "GCType"));
}

// This class is used to record the JITed code position info for JIT
// code profiling.
class JITCodeLineInfo {
 public:
  JITCodeLineInfo() {}

  void SetPosition(intptr_t pc, int pos) {
    AddCodeLineInfo(LineNumInfo(pc, pos));
  }

  struct LineNumInfo {
    LineNumInfo(intptr_t pc, int pos) : pc_(pc), pos_(pos) {}

    intptr_t pc_;
    int pos_;
  };

  std::list<LineNumInfo> *GetLineNumInfo() {
    return &line_num_info_;
  }

 private:
  void AddCodeLineInfo(const LineNumInfo &line_info) {
    line_num_info_.push_back(line_info);
  }
  std::list<LineNumInfo> line_num_info_;
};

struct SameCodeObjects {
  bool operator()(void *key1, void *key2) const {
    return key1 == key2;
  }
};

/*static */ void V8Runtime::JitCodeEventListener(const v8::JitCodeEvent *event) {
  switch (event->type) {
    case v8::JitCodeEvent::CODE_ADDED:
#ifdef _WIN32
      TRACEV8RUNTIME_VERBOSE(
          "V8::JIT",
          TraceLoggingString("CODE_ADDED", "type"),
          TraceLoggingString(
              event->code_type == v8::JitCodeEvent::CodeType::BYTE_CODE ? "BYTE_CODE" : "JIT_CODE", "cookie"),
          TraceLoggingString(std::string(event->name.str, event->name.len).c_str(), "name"));
#endif
      break;

    case v8::JitCodeEvent::CODE_ADD_LINE_POS_INFO: {
      JITCodeLineInfo *line_info = reinterpret_cast<JITCodeLineInfo *>(event->user_data);
      if (line_info != NULL) {
        line_info->SetPosition(static_cast<intptr_t>(event->line_info.offset), static_cast<int>(event->line_info.pos));
      }
      break;
    }
    case v8::JitCodeEvent::CODE_START_LINE_INFO_RECORDING: {
      v8::JitCodeEvent *temp_event = const_cast<v8::JitCodeEvent *>(event);
      temp_event->user_data = new JITCodeLineInfo();
      break;
    }
    case v8::JitCodeEvent::CODE_END_LINE_INFO_RECORDING: {
      JITCodeLineInfo *line_info = reinterpret_cast<JITCodeLineInfo *>(event->user_data);

      std::list<JITCodeLineInfo::LineNumInfo> *lineinfos = line_info->GetLineNumInfo();

      std::string code_details;

      std::list<JITCodeLineInfo::LineNumInfo>::iterator iter;
      for (iter = lineinfos->begin(); iter != lineinfos->end(); iter++) {
        code_details.append(std::to_string(iter->pc_) + ":");
        code_details.append(std::to_string(iter->pos_) + ":");
      }
#ifdef _WIN32
      TRACEV8RUNTIME_VERBOSE(
          "V8::JIT",
          TraceLoggingString("CODE_END_LINE_INFO_RECORDING", "type"),
          TraceLoggingString(
              event->code_type == v8::JitCodeEvent::CodeType::BYTE_CODE ? "BYTE_CODE" : "JIT_CODE", "cookie"),
          TraceLoggingString(code_details.c_str(), "code_details"));
#endif

      break;
    }
    default:
#ifdef _WIN32
      TRACEV8RUNTIME_VERBOSE(
          "V8::JIT",
          TraceLoggingString("DEF", "type"),
          TraceLoggingString(
              event->code_type == v8::JitCodeEvent::CodeType::BYTE_CODE ? "BYTE_CODE" : "JIT_CODE", "cookie"));
#endif
      break;
  }
}

v8::Isolate *V8Runtime::CreateNewIsolate() {
  TRACEV8RUNTIME_VERBOSE("CreateNewIsolate", TraceLoggingString("start", "op"));

  // One per each runtime.
  create_params_.array_buffer_allocator = v8::ArrayBuffer::Allocator::NewDefaultAllocator();

  if (args_.initial_heap_size_in_bytes > 0 || args_.maximum_heap_size_in_bytes > 0) {
    v8::ResourceConstraints constraints;
    constraints.ConfigureDefaultsFromHeapSize(args_.initial_heap_size_in_bytes, args_.maximum_heap_size_in_bytes);

    create_params_.constraints = constraints;
  }

  isolate_ = v8::Isolate::Allocate();
  if (isolate_ == nullptr)
    std::abort();

  isolate_data_ = new v8runtime::IsolateData(isolate_, args_.foreground_task_runner);
  isolate_data_->array_buffer_allocator_ = create_params_.array_buffer_allocator;
  isolate_->SetData(v8runtime::ISOLATE_DATA_SLOT, isolate_data_);
  isolate_data_->enable_multi_thread_ = args_.flags.enableMultiThread;

  v8::Isolate::Initialize(isolate_, create_params_);
  // V8 14.6: internalized strings require the pointer-compression isolate to be current.
  auto locker = IsolateLocker::makeOptionalLocker(isolate_, isolate_data_->enable_multi_thread_);
  v8::Isolate::Scope isolate_scope(isolate_);
  // V8 14.6: ownership is independent of the thread that releases the last context.
  isolate_owner_ = std::shared_ptr<v8::Isolate>(isolate_, [](v8::Isolate *isolate) {
    auto data = static_cast<IsolateData *>(isolate->GetData(ISOLATE_DATA_SLOT));
    data->foreground_task_runner_->close([] {});
    auto allocator = data->array_buffer_allocator_;
    {
      auto locker = IsolateLocker::makeOptionalLocker(isolate, data->enable_multi_thread_);
      v8::Isolate::Scope isolate_scope(isolate);
      delete data;
      isolate->SetData(ISOLATE_DATA_SLOT, nullptr);
      isolate->SetData(ISOLATE_INSPECTOR_SLOT, nullptr);
    }
    isolate->Dispose();
    delete allocator;
  });
  tls_isolate_ = isolate_owner_;

  isolate_data_->CreateProperties();

  if (!args_.flags.ignoreUnhandledPromises) {
    isolate_->SetPromiseRejectCallback(PromiseRejectCallback);
  }

  if (args_.flags.enableJitTracing) {
    isolate_->SetJitCodeEventHandler(v8::kJitCodeEventDefault, JitCodeEventListener);
  }

  if (args_.flags.enableMessageTracing) {
    isolate_->AddMessageListener(OnMessage);
  }

  if (args_.flags.enableGCTracing) {
    isolate_->AddGCPrologueCallback(GCPrologueCallback);
    isolate_->AddGCEpilogueCallback(GCEpilogueCallback);
  }

  isolate_->AddNearHeapLimitCallback(NearHeapLimitCallback, nullptr);

  // TODO :: Toggle for ship builds.
  isolate_->SetAbortOnUncaughtExceptionCallback([](v8::Isolate *) { return true; });

  TRACEV8RUNTIME_VERBOSE("CreateNewIsolate", TraceLoggingString("end", "op"));

  return isolate_;
}

void V8Runtime::createHostObjectConstructorPerContext() {
  // Create and keep the constructor for creating Host objects.
  v8::Local<v8::FunctionTemplate> constructorForHostObjectTemplate = v8::FunctionTemplate::New(GetIsolate());
  v8::Local<v8::ObjectTemplate> hostObjectTemplate = constructorForHostObjectTemplate->InstanceTemplate();
  hostObjectTemplate->SetHandler(v8::NamedPropertyHandlerConfiguration(
      HostObjectProxy::Get, HostObjectProxy::Set, nullptr, nullptr, HostObjectProxy::Enumerator));

  // V8 distinguishes between named properties (strings and symbols) and indexed properties (number)
  // Note that we're not passing an Enumerator here, otherwise we'd be double-counting since JSI doesn't make the
  // distinction
  // V8 14.6: indexed interceptors use the configuration overload.
  hostObjectTemplate->SetHandler(v8::IndexedPropertyHandlerConfiguration(
      HostObjectProxy::GetIndexed, HostObjectProxy::SetIndexed));
  hostObjectTemplate->SetInternalFieldCount(2);
  host_object_tag_.Reset(GetIsolate(), v8::External::New(GetIsolate(), this));
  host_object_constructor_.Reset(
      GetIsolate(), constructorForHostObjectTemplate->GetFunction(GetContextLocal()).ToLocalChecked());
}

void V8Runtime::initializeV8() {
  V8PlatformHolder::initializePlatform(args_.flags.thread_pool_size, [this]() {
#ifdef _WIN32
    globalInitializeTracing();

    v8::V8::SetUnhandledExceptionCallback([](_EXCEPTION_POINTERS *exception_pointers) -> int {
      TRACEV8RUNTIME_CRITICAL("V8::SetUnhandledExceptionCallback");
      // The generated-code handler returns this as EXCEPTION_DISPOSITION; 0 means ExceptionContinueExecution.
      // ExceptionContinueSearch lets the fault reach normal process handling.
      return ExceptionContinueSearch;
    });
#endif

    // We are only allowed to set the flags the first time V8 is being initialized
    std::vector<const char *> argv;
    argv.push_back("v8jsi");

    if (args_.flags.enableGCApi)
      argv.push_back("--expose_gc");

#ifdef _WIN32
    if (args_.flags.enableSystemInstrumentation) {
      // --enable-system-instrumentation is a d8 option, not a V8 engine flag.
      argv.push_back("--enable-etw-stack-walking");
      argv.push_back("--no-enable-etw-by-custom-filter-only");
    }
#endif

    if (args_.flags.sparkplug)
      argv.push_back("--sparkplug");

    if (args_.flags.predictable)
      argv.push_back("--predictable");

    if (args_.flags.optimize_for_size)
      argv.push_back("--optimize_for_size");

    if (args_.flags.always_compact)
      argv.push_back("--always_compact");

    if (args_.flags.jitless)
      argv.push_back("--jitless");

    if (args_.flags.lite_mode)
      argv.push_back("--lite_mode");

    int argc = static_cast<int>(argv.size());
    v8::V8::SetFlagsFromCommandLine(&argc, const_cast<char **>(&argv[0]), false);
  });
}

V8Runtime::V8Runtime(V8RuntimeArgs &&args) : args_(std::move(args)) {
  runtime_task_runner_ = std::make_shared<GatedTaskRunner>(args_.foreground_task_runner);
  initializeV8();

  TRACEV8RUNTIME_VERBOSE("Initializing");

  // Try to reuse the already existing isolate in this thread.
  if ((isolate_owner_ = tls_isolate_.lock())) {
    TRACEV8RUNTIME_WARNING("Reusing existing V8 isolate in the current thread !");
    isolate_ = isolate_owner_.get();
    isolate_data_ = reinterpret_cast<IsolateData *>(isolate_->GetData(ISOLATE_DATA_SLOT));
  } else {
    CreateNewIsolate();
  }

  if (args_.flags.enableMultiThread) isolate_data_->enable_multi_thread_ = true;
  auto locker = IsolateLocker::makeOptionalLocker(isolate_, isolate_data_->enable_multi_thread_);
  v8::Isolate::Scope isolate_scope(isolate_);
  instrumentation_ = std::make_unique<ScopedInstrumentation>(this);

  if (args_.flags.explicitMicrotaskPolicy) {
    isolate_->SetMicrotasksPolicy(v8::MicrotasksPolicy::kExplicit);
  }

  v8::HandleScope handleScope(isolate_);

  auto context = CreateContext(isolate_);
  context_.Reset(isolate_, context);

  // Associate the Runtime with the V8 context
  context->SetAlignedPointerInEmbedderData(ContextEmbedderIndex::Runtime, this);
  // Used by Environment::GetCurrent to know that we are on a node context.
  context->SetAlignedPointerInEmbedderData(ContextEmbedderIndex::ContextTag, V8Runtime::RuntimeContextTagPtr);

  v8::Context::Scope context_scope(context);

#if defined(_WIN32) && defined(V8JSI_ENABLE_INSPECTOR)
  void *inspector_agent = isolate_->GetData(ISOLATE_INSPECTOR_SLOT);
  if (inspector_agent) {
    inspector_agent_ = reinterpret_cast<inspector::Agent *>(inspector_agent)->getShared();
  } else {
    inspector_agent_ = std::make_shared<inspector::Agent>(isolate_, args_.inspectorPort);
    isolate_->SetData(ISOLATE_INSPECTOR_SLOT, inspector_agent_.get());
  }

  const char *context_name =
      args_.debuggerRuntimeName.empty() ? "JSIRuntime context" : args_.debuggerRuntimeName.c_str();
  inspector_agent_->addContext(GetContextLocal(), context_name);

  if (args_.flags.enableInspector) {
    TRACEV8RUNTIME_VERBOSE("Inspector enabled");
    inspector_agent_->start();

    if (args_.flags.waitForDebugger) {
      TRACEV8RUNTIME_VERBOSE("Waiting for inspector frontend to attach");
      inspector_agent_->waitForDebugger();
    }
  }
#endif

  createHostObjectConstructorPerContext();
}

void V8Runtime::StopForegroundTasks() {
  // v8-jsi security: unblock a paused last context before waiting for tasks.
  runtime_task_runner_->close([this] {
#if defined(_WIN32) && defined(V8JSI_ENABLE_INSPECTOR)
    if (inspector_agent_ && inspector_agent_->hasSingleContext()) inspector_agent_->prepareForShutdown();
#endif
  });
}

V8Runtime::~V8Runtime() {
  StopForegroundTasks();
#if defined(_WIN32) && defined(V8JSI_ENABLE_INSPECTOR)
  if (inspector_agent_ && inspector_agent_->hasSingleContext()) inspector_agent_->closeTasks();
#endif
  {
    IsolateLocker isolate_locker(this);
#if defined(_WIN32) && defined(V8JSI_ENABLE_INSPECTOR)
    if (inspector_agent_) {
      if (inspector_agent_->hasSingleContext()) isolate_->SetData(ISOLATE_INSPECTOR_SLOT, nullptr);
      inspector_agent_->removeContext(GetContextLocal());
      // V8 14.6: shutdown dispatch needs the isolate lock and a live context.
      inspector_agent_.reset();
    }
#endif

    {
      HostObjectLifetimeTrackers retiredTrackers;
      host_object_lifetime_tracker_list_.for_each([](HostObjectLifetimeTracker &tracker) { tracker.ResetHandle(); });

      while (!host_object_lifetime_tracker_list_.empty() || !collected_host_object_trackers_.empty()) {
        ReleaseCollectedHostObjects();
        if (!host_object_lifetime_tracker_list_.empty()) {
          auto tracker = host_object_lifetime_tracker_list_.pop_front();
          tracker->ResetHandle();
          auto &retired = *tracker;
          retiredTrackers.push_back(std::move(tracker));
          // Keep the proxy shells alive until every capture has been released:
          // a capture's destructor can reenter another host function.
          retired.ReleaseResources();
        }
      }

      GetAndClearLastUnhandledPromiseRejection();
    }

    host_object_tag_.Reset();
    host_object_constructor_.Reset();
    context_.Reset();
  }
  isolate_owner_.reset();

  // Note :: We never dispose V8 here. Is it required ?
}

v8::Local<v8::String> V8Runtime::loadJavaScript(const std::shared_ptr<const jsi::Buffer> &buffer, std::uint64_t &hash) {
  v8::EscapableHandleScope handle_scope(GetIsolate());

  bool isAscii = murmurhash(buffer->data(), buffer->size(), hash);

  v8::Local<v8::String> sourceV8String;
  if (isAscii) {
    // This pointer is cleaned up by the platform
    ExternalOwningOneByteStringResource *external_string_resource = new ExternalOwningOneByteStringResource(buffer);
    if (!v8::String::NewExternalOneByte(GetIsolate(), external_string_resource).ToLocal(&sourceV8String)) {
      std::abort();
    }
  } else {
    if (!v8::String::NewFromUtf8(
             GetIsolate(),
             reinterpret_cast<const char *>(buffer->data()),
             v8::NewStringType::kNormal,
             static_cast<int>(buffer->size()))
             .ToLocal(&sourceV8String)) {
      std::abort();
    }
  }

  return handle_scope.Escape(sourceV8String);
}

jsi::Value V8Runtime::evaluateJavaScript(
    const std::shared_ptr<const jsi::Buffer> &buffer,
    const std::string &sourceURL) {
  TRACEV8RUNTIME_VERBOSE("evaluateJavaScript", TraceLoggingString("start", "op"));

  IsolateLocker isolate_locker(this);

  std::uint64_t hash{0};
  v8::Local<v8::String> sourceV8String = loadJavaScript(buffer, hash);
  jsi::Value result = createValueInternal(GetIsolate(), ExecuteString(sourceV8String, sourceURL, hash));

  TRACEV8RUNTIME_VERBOSE("evaluateJavaScript", TraceLoggingString("end", "op"));

  return result;
}

#if JSI_VERSION >= 12
void V8Runtime::queueMicrotask(const jsi::Function &callback) {
  IsolateLocker isolate_locker(this);
  v8::Local<v8::Function> v8Function = v8::Local<v8::Function>::Cast(objectRef(callback));
  GetIsolate()->EnqueueMicrotask(v8Function);
}
#endif

#if JSI_VERSION >= 4
bool V8Runtime::drainMicrotasks(int /*maxMicrotasksHint*/) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  if (isolate->GetMicrotasksPolicy() == v8::MicrotasksPolicy::kExplicit) {
    isolate->PerformMicrotaskCheckpoint();
  }
  return true;
}
#endif

v8::Local<v8::Context> V8Runtime::CreateContext(v8::Isolate *isolate) {
  // Create a template for the global object.

  TRACEV8RUNTIME_VERBOSE("CreateContext", TraceLoggingString("start", "op"));

  v8::Local<v8::ObjectTemplate> global = v8::ObjectTemplate::New(isolate);

  v8::Local<v8::Context> context = v8::Context::New(isolate, NULL, global);
  context->SetAlignedPointerInEmbedderData(1, this);

  TRACEV8RUNTIME_VERBOSE("CreateContext", TraceLoggingString("end", "op"));

  return context;
}

class ByteArrayBuffer final : public jsi::Buffer {
 public:
  size_t size() const override {
    return length_;
  }

  const uint8_t *data() const override {
    return data_;
  }

  uint8_t *data() {
    std::terminate();
  }

  ByteArrayBuffer(const uint8_t *data, int length) : data_(data), length_(length) {}

 private:
  const uint8_t *data_;
  int length_;
};

v8::Local<v8::Value>
V8Runtime::ExecuteString(const v8::Local<v8::String> &source, const std::string &sourceURL, std::uint64_t hash) {
  v8::EscapableHandleScope handle_scope(GetIsolate());

  v8::TryCatch try_catch(GetIsolate());

  v8::Local<v8::String> urlV8String =
      v8::String::NewFromUtf8(GetIsolate(), reinterpret_cast<const char *>(sourceURL.c_str())).ToLocalChecked();
  // V8 14.6: the origin no longer takes an isolate.
  v8::ScriptOrigin origin(urlV8String);

  v8::Local<v8::Script> script;

  v8::ScriptCompiler::CompileOptions options = v8::ScriptCompiler::CompileOptions::kNoCompileOptions;
  v8::ScriptCompiler::CachedData *cached_data = nullptr;

  jsi::JSRuntimeVersion_t runtimeVersion = v8::ScriptCompiler::CachedDataVersionTag();

  std::shared_ptr<const jsi::Buffer> cache;
  if (args_.preparedScriptStore) {
    jsi::ScriptSignature scriptSignature = {sourceURL, hash};
    jsi::JSRuntimeSignature runtimeSignature = {"V8", runtimeVersion};
    cache = args_.preparedScriptStore->tryGetPreparedScript(scriptSignature, runtimeSignature, "perf");
  }

  if (cache) {
    cached_data = new v8::ScriptCompiler::CachedData(cache->data(), static_cast<int>(cache->size()));
    options = v8::ScriptCompiler::CompileOptions::kConsumeCodeCache;
  } else {
    // Eager compile so that we will write it to disk.
    // options = v8::ScriptCompiler::CompileOptions::kEagerCompile;
    options = v8::ScriptCompiler::CompileOptions::kNoCompileOptions;
  }

  v8::ScriptCompiler::Source script_source(source, origin, cached_data);

  if (!v8::ScriptCompiler::Compile(GetContextLocal(), &script_source, options).ToLocal(&script)) {
    // Print errors that happened during compilation.
    if (/*report_exceptions*/ true)
      ReportException(&try_catch);
    return handle_scope.Escape(v8::Undefined(GetIsolate()));
  } else {
    v8::Local<v8::Value> result;
    if (!script->Run(GetContextLocal()).ToLocal(&result)) {
      assert(try_catch.HasCaught());
      // Print errors that happened during execution.
      if (/*report_exceptions*/ true) {
        ReportException(&try_catch);
      }
      return handle_scope.Escape(v8::Undefined(GetIsolate()));
    } else {
      assert(!try_catch.HasCaught());

      if (args_.preparedScriptStore &&
          (options != v8::ScriptCompiler::CompileOptions::kConsumeCodeCache || cached_data->rejected)) {
        v8::ScriptCompiler::CachedData *codeCache = v8::ScriptCompiler::CreateCodeCache(script->GetUnboundScript());

        jsi::ScriptSignature scriptSignature = {sourceURL, hash};
        jsi::JSRuntimeSignature runtimeSignature = {"V8", runtimeVersion};

        args_.preparedScriptStore->persistPreparedScript(
            std::make_shared<ByteArrayBuffer>(codeCache->data, codeCache->length),
            scriptSignature,
            runtimeSignature,
            "perf");
      }

      return handle_scope.Escape(result);
    }
  }
}

class V8PreparedJavaScript : public facebook::jsi::PreparedJavaScript {
 public:
  jsi::ScriptSignature scriptSignature;
  jsi::JSRuntimeSignature runtimeSignature;
  std::vector<uint8_t> buffer;

  // What's the point of bytecode if we need to preserve the full source too?
  // TODO: Figure out if there's a way to use the bytecode only with V8
  std::shared_ptr<const facebook::jsi::Buffer> sourceBuffer;
  v8::Global<v8::Script> script;
};

std::shared_ptr<const facebook::jsi::PreparedJavaScript> V8Runtime::prepareJavaScript(
    const std::shared_ptr<const facebook::jsi::Buffer> &buffer,
    std::string sourceURL) {
  IsolateLocker isolate_locker(this);
  v8::TryCatch try_catch(GetIsolate());

  std::uint64_t hash{0};
  v8::Local<v8::String> sourceV8String = loadJavaScript(buffer, hash);

  v8::Local<v8::String> urlV8String =
      v8::String::NewFromUtf8(GetIsolate(), reinterpret_cast<const char *>(sourceURL.c_str())).ToLocalChecked();
  // V8 14.6: the origin no longer takes an isolate.
  v8::ScriptOrigin origin(urlV8String);
  v8::Local<v8::Script> script;
  v8::ScriptCompiler::CompileOptions options = v8::ScriptCompiler::CompileOptions::kNoCompileOptions;
  v8::ScriptCompiler::CachedData *cached_data = nullptr;

  v8::ScriptCompiler::Source script_source(sourceV8String, origin, cached_data);

  if (!v8::ScriptCompiler::Compile(GetContextLocal(), &script_source, options).ToLocal(&script)) {
    ReportException(&try_catch);
    return nullptr;
  } else {
    v8::ScriptCompiler::CachedData *codeCache = v8::ScriptCompiler::CreateCodeCache(script->GetUnboundScript());

    auto prepared = std::make_shared<V8PreparedJavaScript>();
    prepared->scriptSignature = {sourceURL, hash};
    prepared->runtimeSignature = {"V8", v8::ScriptCompiler::CachedDataVersionTag()};
    prepared->buffer.assign(codeCache->data, codeCache->data + codeCache->length);
    prepared->sourceBuffer = buffer;
    return prepared;
  }
}

std::shared_ptr<const facebook::jsi::PreparedJavaScript> V8Runtime::prepareJavaScript2(
    const std::shared_ptr<const facebook::jsi::Buffer> &buffer,
    std::string sourceURL) {
  std::shared_ptr<V8PreparedJavaScript> prepared;

  v8::TryCatch try_catch(GetIsolate());

  std::uint64_t hash{0};
  v8::Local<v8::String> sourceV8String = loadJavaScript(buffer, hash);

  v8::Local<v8::String> urlV8String =
      v8::String::NewFromUtf8(GetIsolate(), reinterpret_cast<const char *>(sourceURL.c_str())).ToLocalChecked();
  // V8 14.6: the origin no longer takes an isolate.
  v8::ScriptOrigin origin(urlV8String);

  v8::Local<v8::Script> script;

  v8::ScriptCompiler::CompileOptions options = v8::ScriptCompiler::CompileOptions::kNoCompileOptions;
  v8::ScriptCompiler::CachedData *cached_data = nullptr;

  jsi::JSRuntimeVersion_t runtimeVersion = v8::ScriptCompiler::CachedDataVersionTag();
  jsi::ScriptSignature scriptSignature = {sourceURL, hash};
  jsi::JSRuntimeSignature runtimeSignature = {"V8", runtimeVersion};

  std::shared_ptr<const jsi::Buffer> cache;
  if (args_.preparedScriptStore) {
    cache = args_.preparedScriptStore->tryGetPreparedScript(scriptSignature, runtimeSignature, "perf");
  }

  if (cache) {
    cached_data = new v8::ScriptCompiler::CachedData(cache->data(), static_cast<int>(cache->size()));
    options = v8::ScriptCompiler::CompileOptions::kConsumeCodeCache;
  } else if (args_.preparedScriptStore) {
    options = v8::ScriptCompiler::CompileOptions::kNoCompileOptions;
  }

  v8::ScriptCompiler::Source script_source(sourceV8String, origin, cached_data);

  if (!v8::ScriptCompiler::Compile(GetContextLocal(), &script_source, options).ToLocal(&script)) {
    // Print errors that happened during compilation.
    ReportException(&try_catch);
    if (options == v8::ScriptCompiler::CompileOptions::kConsumeCodeCache) {
      // Try to rebuild cache if it is in a bad state.
      options = v8::ScriptCompiler::CompileOptions::kEagerCompile;
      if (!v8::ScriptCompiler::Compile(GetContextLocal(), &script_source, options).ToLocal(&script)) {
        ReportException(&try_catch);
        return prepared;
      }
    }
  }

  v8::ScriptCompiler::CachedData *codeCache = v8::ScriptCompiler::CreateCodeCache(script->GetUnboundScript());

  if (args_.preparedScriptStore && options == v8::ScriptCompiler::CompileOptions::kEagerCompile) {
    args_.preparedScriptStore->persistPreparedScript(
        std::make_shared<ByteArrayBuffer>(codeCache->data, codeCache->length),
        scriptSignature,
        runtimeSignature,
        "perf");
  }

  prepared = std::make_shared<V8PreparedJavaScript>();
  prepared->scriptSignature = scriptSignature;
  prepared->runtimeSignature = runtimeSignature;
  prepared->buffer.assign(codeCache->data, codeCache->data + codeCache->length);
  prepared->sourceBuffer = buffer;
  prepared->script.Reset(isolate_, script);
  return prepared;
}

v8::Local<v8::Value> V8Runtime::evaluatePreparedJavaScript2(
    const std::shared_ptr<const facebook::jsi::PreparedJavaScript> &js) {
  const V8PreparedJavaScript *prepared = static_cast<const V8PreparedJavaScript *>(js.get());
  v8::EscapableHandleScope handle_scope(GetIsolate());

  v8::TryCatch try_catch(GetIsolate());

  v8::Local<v8::Script> script = prepared->script.Get(GetIsolate());

  v8::Local<v8::Value> result;
  if (!script->Run(GetContextLocal()).ToLocal(&result)) {
    assert(try_catch.HasCaught());
    ReportException(&try_catch);
    result = v8::Undefined(GetIsolate());
  } else {
    assert(!try_catch.HasCaught());
  }

  return handle_scope.Escape(result);
}

facebook::jsi::Value V8Runtime::evaluatePreparedJavaScript(
    const std::shared_ptr<const facebook::jsi::PreparedJavaScript> &js) {
  IsolateLocker isolate_locker(this);

  auto prepared = static_cast<const V8PreparedJavaScript *>(js.get());

  v8::TryCatch try_catch(GetIsolate());

  std::uint64_t hash{0};
  v8::Local<v8::String> sourceV8String = loadJavaScript(prepared->sourceBuffer, hash);

  if (prepared->scriptSignature.version != hash) {
    // hash mismatch, we need to recompile the source
    throw jsi::JSINativeException("Prepared JavaScript cache is invalid (Hash mismatch)");
  }

  if (prepared->runtimeSignature.version != v8::ScriptCompiler::CachedDataVersionTag()) {
    // V8 version mismatch, we need to recompile the source
    throw jsi::JSINativeException("Prepared JavaScript cache is invalid (V8 version mismatch)");
  }

  v8::Local<v8::String> urlV8String =
      v8::String::NewFromUtf8(GetIsolate(), reinterpret_cast<const char *>(prepared->scriptSignature.url.c_str()))
          .ToLocalChecked();
  // V8 14.6: the origin no longer takes an isolate.
  v8::ScriptOrigin origin(urlV8String);
  v8::Local<v8::Script> script;

  v8::ScriptCompiler::CompileOptions options = v8::ScriptCompiler::CompileOptions::kConsumeCodeCache;
  v8::ScriptCompiler::CachedData *cached_data =
      new v8::ScriptCompiler::CachedData(prepared->buffer.data(), static_cast<int>(prepared->buffer.size()));

  v8::ScriptCompiler::Source script_source(sourceV8String, origin, cached_data);

  if (!v8::ScriptCompiler::Compile(GetContextLocal(), &script_source, options).ToLocal(&script)) {
    ReportException(&try_catch);
    return jsi::Value::undefined();
  } else {
    v8::Local<v8::Value> result;
    if (!script->Run(GetContextLocal()).ToLocal(&result)) {
      assert(try_catch.HasCaught());
      ReportException(&try_catch);
      return jsi::Value::undefined();
    } else {
      assert(!try_catch.HasCaught());
      return createValueInternal(GetIsolate(), result);
    }
  }
}

void V8Runtime::ReportException(v8::TryCatch *try_catch) {
  IsolateLocker isolate_locker(this);
  v8::Local<v8::Message> message = try_catch->Message();
  if (message.IsEmpty()) {
    // V8 didn't provide any extra information about this error; just
    // throw the exception.
    v8::String::Utf8Value exception(GetIsolate(), try_catch->Exception());
    throw jsi::JSError(*this, ToCString(exception));
  } else {
    std::stringstream sstr;

    v8::Local<v8::Value> stack_trace_string;
    if (try_catch->StackTrace(GetContextLocal()).ToLocal(&stack_trace_string) && stack_trace_string->IsString() &&
        v8::Local<v8::String>::Cast(stack_trace_string)->Length() > 0) {
      v8::String::Utf8Value stack_trace(GetIsolate(), stack_trace_string);
      const char *stack_trace_string2 = ToCString(stack_trace);
      sstr << stack_trace_string2 << std::endl;
    }

    v8::String::Utf8Value ex_message(GetIsolate(), message->Get());
    std::string ex_messages = ToCString(ex_message);
    if (ex_messages.rfind("Uncaught Error:", 0) == 0) {
      // V8 adds an "Uncaught Error: " before any message string any time we read it, this strips it out.
      ex_messages.erase(0, 16);
    }

    TRACEV8RUNTIME_CRITICAL(
        "Exception",
        TraceLoggingString(ex_messages.c_str(), "ex_messages"),
        TraceLoggingString(sstr.str().c_str(), "sstr"));

    // V8 doesn't actually capture the current callstack (as we're outside of scope when this gets called)
    // See also https://v8.dev/docs/stack-trace-api
    std::string stack = sstr.str();
    if (stack.find("Maximum call stack size exceeded") == std::string::npos &&
        ex_messages.find("Maximum call stack size exceeded") == std::string::npos) {
      auto err = jsi::JSError(*this, ex_messages);

      // JSError(rt, msg) falls back to a String value if globalThis.Error fails or was clobbered.
      if (err.value().isObject()) {
        err.value().getObject(*this).setProperty(*this, "stack", facebook::jsi::String::createFromUtf8(*this, stack));
      }

      // The "stack" includes the message in V8, but JSI tracks the message and the callstack as 2 separate properties
      // so let's strip it out The format of stack is "%ErrorType%: %Message%\n%Callstack%" where %Message% can
      // include newline characters as well.
      auto numNewLines = std::count(ex_messages.cbegin(), ex_messages.cend(), '\n');
      auto endOfMessage = stack.find("\n");
      for (size_t j = 0; j < numNewLines && endOfMessage != std::string::npos; j++) {
        endOfMessage = stack.find("\n", endOfMessage + 1);
      }
      if (endOfMessage != std::string::npos) {
        stack.erase(0, endOfMessage + 1);
      }

      err.setStack(stack);
      throw err;
    } else {
      // Already in stack overflow: preserve the original V8 RangeError directly
      // without re-entering JS (avoids recursive Object/Error construction and
      // exponential message growth while unwinding nested HostFunction frames).
      v8::Local<v8::Value> rawException = try_catch->Exception();
      throw jsi::JSError(
          rawException.IsEmpty() ? jsi::Value::undefined() : createValueInternal(GetIsolate(), rawException),
          ex_messages,
          stack);
    }
  }
}

jsi::Object V8Runtime::global() {
  IsolateLocker isolate_locker(this);
  return make<jsi::Object>(V8PersistentValue::make(GetIsolate(), GetContextLocal()->Global()));
}

std::string V8Runtime::description() {
  if (desc_.empty()) {
    desc_ = std::string("<V8Runtime>");
  }
  return desc_;
}

bool V8Runtime::isInspectable() {
  return false;
}

// Shallow clone
jsi::Runtime::PointerValue *V8Runtime::cloneString(const jsi::Runtime::PointerValue *pv) {
  if (!pv) {
    return nullptr;
  }

  IsolateLocker isolate_locker(this);
  const V8PointerValueBase *val = static_cast<const V8PointerValueBase *>(pv);
  return V8PersistentValue::make(GetIsolate(), val->get(GetIsolate()));
}

jsi::Runtime::PointerValue *V8Runtime::cloneObject(const jsi::Runtime::PointerValue *pv) {
  if (!pv) {
    return nullptr;
  }

  IsolateLocker isolate_locker(this);
  const V8PointerValueBase *val = static_cast<const V8PointerValueBase *>(pv);
  return V8PersistentValue::make(GetIsolate(), val->get(GetIsolate()));
}

jsi::Runtime::PointerValue *V8Runtime::clonePropNameID(const jsi::Runtime::PointerValue *pv) {
  if (!pv) {
    return nullptr;
  }

  IsolateLocker isolate_locker(this);
  const V8PointerValueBase *val = static_cast<const V8PointerValueBase *>(pv);
  return V8PersistentValue::make(GetIsolate(), val->get(GetIsolate()));
}

jsi::Runtime::PointerValue *V8Runtime::cloneSymbol(const jsi::Runtime::PointerValue *pv) {
  if (!pv) {
    return nullptr;
  }

  IsolateLocker isolate_locker(this);
  const V8PointerValueBase *val = static_cast<const V8PointerValueBase *>(pv);
  return V8PersistentValue::make(GetIsolate(), val->get(GetIsolate()));
}

#if JSI_VERSION >= 6
jsi::Runtime::PointerValue *V8Runtime::cloneBigInt(const jsi::Runtime::PointerValue *pv) {
  if (!pv) {
    return nullptr;
  }

  IsolateLocker isolate_locker(this);
  const V8PointerValueBase *val = static_cast<const V8PointerValueBase *>(pv);
  return V8PersistentValue::make(GetIsolate(), val->get(GetIsolate()));
}
#endif

std::string V8Runtime::symbolToString(const jsi::Symbol &sym) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::Local<v8::Value> desc = symbolRef(sym)->Description(isolate);
  if (desc->IsString()) {
    return "Symbol(" + JSStringToSTLString(isolate, desc.As<v8::String>()) + ")";
  }
  return "Symbol()";
}

jsi::PropNameID V8Runtime::createPropNameIDFromAscii(const char *str, size_t length) {
  if (length > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw makeJSINativeException("Property name length exceeds maximum supported by V8");
  }
  IsolateLocker isolate_locker(this);
  v8::Local<v8::String> v8String;
  if (!v8::String::NewFromOneByte(
           GetIsolate(),
           reinterpret_cast<const uint8_t *>(str),
           v8::NewStringType::kInternalized,
           static_cast<int>(length))
           .ToLocal(&v8String)) {
    throw jsi::JSError(*this, "Unable to create property id");
  }

  return make<jsi::PropNameID>(V8PersistentValue::make(GetIsolate(), v8String));
}

jsi::PropNameID V8Runtime::createPropNameIDFromUtf8(const uint8_t *utf8, size_t length) {
  if (length > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw makeJSINativeException("Property name length exceeds maximum supported by V8");
  }
  IsolateLocker isolate_locker(this);
  v8::Local<v8::String> v8String;
  if (!v8::String::NewFromUtf8(
           GetIsolate(),
           reinterpret_cast<const char *>(utf8),
           v8::NewStringType::kInternalized,
           static_cast<int>(length))
           .ToLocal(&v8String)) {
    throw jsi::JSError(*this, "Unable to create property id");
  }

  return make<jsi::PropNameID>(V8PersistentValue::make(GetIsolate(), v8String));
}

#if JSI_VERSION >= 19
jsi::PropNameID V8Runtime::createPropNameIDFromUtf16(const char16_t *utf16, size_t length) {
  if (length > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw makeJSINativeException("Property name length exceeds maximum supported by V8");
  }
  IsolateLocker isolate_locker(this);
  v8::Local<v8::String> v8String;
  if (!v8::String::NewFromTwoByte(
           GetIsolate(),
           reinterpret_cast<const uint16_t *>(utf16),
           v8::NewStringType::kInternalized,
           static_cast<int>(length))
           .ToLocal(&v8String)) {
    throw jsi::JSError(*this, "Unable to create UTF16 property id");
  }

  return make<jsi::PropNameID>(V8PersistentValue::make(GetIsolate(), v8String));
}
#endif

jsi::PropNameID V8Runtime::createPropNameIDFromString(const jsi::String &str) {
  IsolateLocker isolate_locker(this);
  return make<jsi::PropNameID>(V8PersistentValue::make(GetIsolate(), stringRef(str)));
}

#if JSI_VERSION >= 5
jsi::PropNameID V8Runtime::createPropNameIDFromSymbol(const jsi::Symbol &sym) {
  IsolateLocker isolate_locker(this);
  return make<jsi::PropNameID>(V8PersistentValue::make(GetIsolate(), symbolRef(sym)));
}
#endif

std::string V8Runtime::utf8(const jsi::PropNameID &sym) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::Local<v8::Value> val = valueRef(sym);
  if (val->IsString()) {
    return JSStringToSTLString(isolate, val.As<v8::String>());
  }
  if (val->IsSymbol()) {
    v8::Local<v8::Value> desc = val.As<v8::Symbol>()->Description(isolate);
    if (desc->IsString()) {
      return JSStringToSTLString(isolate, desc.As<v8::String>());
    }
  }
  return {};
}

bool V8Runtime::compare(const jsi::PropNameID &a, const jsi::PropNameID &b) {
  IsolateLocker isolate_locker(this);
  return valueRef(a)->Equals(GetContextLocal(), valueRef(b)).ToChecked();
}

jsi::String V8Runtime::createStringFromAscii(const char *str, size_t length) {
  if (length > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw makeJSINativeException("String length exceeds maximum supported by V8");
  }
  IsolateLocker isolate_locker(this);
  v8::Local<v8::String> v8string;
  if (!v8::String::NewFromOneByte(
           GetIsolate(),
           reinterpret_cast<const uint8_t *>(str),
           v8::NewStringType::kNormal,
           static_cast<int>(length))
           .ToLocal(&v8string)) {
    throw jsi::JSError(*this, "V8 string creation failed.");
  }

  return make<jsi::String>(V8PersistentValue::make(GetIsolate(), v8string));
}

jsi::String V8Runtime::createStringFromUtf8(const uint8_t *str, size_t length) {
  if (length > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw makeJSINativeException("String length exceeds maximum supported by V8");
  }
  IsolateLocker isolate_locker(this);
  v8::Local<v8::String> v8string;
  if (!v8::String::NewFromUtf8(
           GetIsolate(), reinterpret_cast<const char *>(str), v8::NewStringType::kNormal, static_cast<int>(length))
           .ToLocal(&v8string)) {
    throw jsi::JSError(*this, "V8 string creation failed.");
  }

  return make<jsi::String>(V8PersistentValue::make(GetIsolate(), v8string));
}

#if JSI_VERSION >= 19
jsi::String V8Runtime::createStringFromUtf16(const char16_t *utf16, size_t length) {
  if (length > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw makeJSINativeException("String length exceeds maximum supported by V8");
  }
  IsolateLocker isolate_locker(this);
  v8::Local<v8::String> v8string;
  if (!v8::String::NewFromTwoByte(
           GetIsolate(),
           reinterpret_cast<const uint16_t *>(utf16),
           v8::NewStringType::kNormal,
           static_cast<int>(length))
           .ToLocal(&v8string)) {
    throw jsi::JSError(*this, "V8 UTF-16 string creation failed.");
  }

  return make<jsi::String>(V8PersistentValue::make(GetIsolate(), v8string));
}
#endif

std::string V8Runtime::utf8(const jsi::String &str) {
  IsolateLocker isolate_locker(this);
  return JSStringToSTLString(GetIsolate(), stringRef(str));
}

jsi::Object V8Runtime::createObject() {
  IsolateLocker isolate_locker(this);
  return make<jsi::Object>(V8PersistentValue::make(GetIsolate(), v8::Object::New(GetIsolate())));
}

jsi::Object V8Runtime::createObject(std::shared_ptr<jsi::HostObject> hostobject) {
  IsolateLocker isolate_locker(this);
  ReleaseCollectedHostObjects();
  v8::Isolate *isolate = GetIsolate();
  auto hostObjectProxy = std::make_unique<HostObjectProxy>(*this, hostobject);
  v8::Local<v8::Object> newObject;
  if (!host_object_constructor_.Get(isolate)->NewInstance(GetContextLocal()).ToLocal(&newObject)) {
    throw jsi::JSError(*this, "HostObject construction failed!!");
  }

  newObject->SetInternalField(0, v8::External::New(isolate, hostObjectProxy.get()));
  newObject->SetInternalField(1, host_object_tag_.Get(isolate));

  AddHostObjectLifetimeTracker(
      std::make_unique<HostObjectLifetimeTracker>(*this, newObject, std::move(hostObjectProxy)));

  return make<jsi::Object>(V8PersistentValue::make(isolate, newObject));
}

std::shared_ptr<jsi::HostObject> V8Runtime::getHostObject(const jsi::Object &obj) {
  IsolateLocker isolate_locker(this);
  v8::Local<v8::External> internalField =
      v8::Local<v8::External>::Cast(objectRef(obj)->GetInternalField(0).As<v8::Value>());
  HostObjectProxy *hostObjectProxy = reinterpret_cast<HostObjectProxy *>(internalField->Value());
  return hostObjectProxy->getHostObject();
}

jsi::Value V8Runtime::getProperty(const jsi::Object &obj, const jsi::String &name) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::TryCatch trycatch(isolate);
  v8::Local<v8::Value> result;
  if (!objectRef(obj)->Get(GetContextLocal(), stringRef(name)).ToLocal(&result)) {
    if (trycatch.HasCaught()) {
      ReportException(&trycatch);
    }
    throw jsi::JSError(*this, "V8Runtime::getProperty failed.");
  }
  return createValueInternal(isolate, result);
}

jsi::Value V8Runtime::getProperty(const jsi::Object &obj, const jsi::PropNameID &name) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::TryCatch trycatch(isolate);
  v8::Local<v8::Value> result;
  if (!objectRef(obj)->Get(GetContextLocal(), valueRef(name)).ToLocal(&result)) {
    if (trycatch.HasCaught()) {
      ReportException(&trycatch);
    }
    throw jsi::JSError(*this, "V8Runtime::getProperty failed.");
  }
  return createValueInternal(isolate, result);
}

bool V8Runtime::hasProperty(const jsi::Object &obj, const jsi::String &name) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::TryCatch trycatch(isolate);
  v8::Maybe<bool> result = objectRef(obj)->Has(GetContextLocal(), stringRef(name));
  if (result.IsNothing()) {
    if (trycatch.HasCaught()) {
      ReportException(&trycatch);
    }
    throw jsi::JSError(*this, "V8Runtime::hasPropertyValue failed.");
  }
  return result.FromJust();
}

bool V8Runtime::hasProperty(const jsi::Object &obj, const jsi::PropNameID &name) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::TryCatch trycatch(isolate);
  v8::Maybe<bool> result = objectRef(obj)->Has(GetContextLocal(), valueRef(name));
  if (result.IsNothing()) {
    if (trycatch.HasCaught()) {
      ReportException(&trycatch);
    }
    throw jsi::JSError(*this, "V8Runtime::hasPropertyValue failed.");
  }
  return result.FromJust();
}

void V8Runtime::setPropertyValue(
    JSI_CONST_10 jsi::Object &object,
    const jsi::PropNameID &name,
    const jsi::Value &value) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::TryCatch trycatch(isolate);
  v8::Maybe<bool> result =
      objectRef(object)->Set(GetContextLocal(), valueRef(name), valueReferenceInternal(isolate, value));
  if (trycatch.HasCaught()) {
    ReportException(&trycatch);
  }
  if (!result.FromMaybe(false)) {
    throw jsi::JSError(*this, "V8Runtime::setPropertyValue failed.");
  }
}

void V8Runtime::setPropertyValue(JSI_CONST_10 jsi::Object &object, const jsi::String &name, const jsi::Value &value) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::TryCatch trycatch(isolate);
  v8::Maybe<bool> result =
      objectRef(object)->Set(GetContextLocal(), stringRef(name), valueReferenceInternal(isolate, value));
  if (trycatch.HasCaught()) {
    ReportException(&trycatch);
  }
  if (!result.FromMaybe(false)) {
    throw jsi::JSError(*this, "V8Runtime::setPropertyValue failed.");
  }
}

bool V8Runtime::isArray(const jsi::Object &obj) const {
  IsolateLocker isolate_locker(this);
  return objectRef(obj)->IsArray();
}

bool V8Runtime::isArrayBuffer(const jsi::Object &obj) const {
  IsolateLocker isolate_locker(this);
  return objectRef(obj)->IsArrayBuffer();
}

uint8_t *V8Runtime::data(const jsi::ArrayBuffer &obj) {
  IsolateLocker isolate_locker(this);
  return reinterpret_cast<uint8_t *>(objectRef(obj).As<v8::ArrayBuffer>()->GetBackingStore()->Data());
}

size_t V8Runtime::size(const jsi::ArrayBuffer &obj) {
  IsolateLocker isolate_locker(this);
  return objectRef(obj).As<v8::ArrayBuffer>()->ByteLength();
}

bool V8Runtime::isFunction(const jsi::Object &obj) const {
  IsolateLocker isolate_locker(this);
  return objectRef(obj)->IsFunction();
}

bool V8Runtime::isHostObject(const jsi::Object &obj) const {
  IsolateLocker isolate_locker(this);
  v8::Local<v8::Object> v8Obj = objectRef(obj);
  if (v8Obj->InternalFieldCount() != 2) {
    return false;
  }

  v8::Local<v8::Data> tagData = v8Obj->GetInternalField(1);
  if (tagData.IsEmpty() || !tagData->IsValue()) {
    return false;
  }
  v8::Local<v8::Value> tagVal = tagData.As<v8::Value>();
  if (!tagVal->IsExternal() || tagVal.As<v8::External>()->Value() != this) {
    return false;
  }

  v8::Local<v8::Data> proxyData = v8Obj->GetInternalField(0);
  if (proxyData.IsEmpty() || !proxyData->IsValue()) {
    return false;
  }
  v8::Local<v8::Value> proxyVal = proxyData.As<v8::Value>();
  return proxyVal->IsExternal() && proxyVal.As<v8::External>()->Value() != nullptr;
}

// Very expensive
jsi::Array V8Runtime::getPropertyNames(const jsi::Object &obj) {
  IsolateLocker isolate_locker(this);
  v8::Local<v8::Array> propNames = objectRef(obj)
                                       ->GetPropertyNames(
                                           GetContextLocal(),
                                           v8::KeyCollectionMode::kIncludePrototypes,
                                           static_cast<v8::PropertyFilter>(v8::ONLY_ENUMERABLE | v8::SKIP_SYMBOLS),
                                           v8::IndexFilter::kIncludeIndices,
                                           v8::KeyConversionMode::kConvertToString)
                                       .ToLocalChecked();
  return make<jsi::Object>(V8PersistentValue::make(GetIsolate(), propNames)).getArray(*this);
}

jsi::WeakObject V8Runtime::createWeakObject(const jsi::Object &obj) {
  IsolateLocker isolate_locker(this);
  return make<jsi::WeakObject>(V8WeakObjectValue::make(GetIsolate(), objectRef(obj)));
}

jsi::Value V8Runtime::lockWeakObject(JSI_NO_CONST_3 JSI_CONST_10 jsi::WeakObject &weakObj) {
  IsolateLocker isolate_locker(this);

  v8::Isolate *isolate = GetIsolate();
  const V8WeakObjectValue *v8WeakObject = static_cast<const V8WeakObjectValue *>(getPointerValue(weakObj));
  v8::Local<v8::Object> obj = v8WeakObject->get(isolate);

  if (!obj.IsEmpty())
    return createValueInternal(isolate, obj);

  return jsi::Value();
}

jsi::Array V8Runtime::createArray(size_t length) {
  if (length > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw makeJSINativeException("Array length exceeds maximum supported by V8");
  }
  IsolateLocker isolate_locker(this);
  return make<jsi::Object>(
             V8PersistentValue::make(GetIsolate(), v8::Array::New(GetIsolate(), static_cast<int>(length))))
      .getArray(*this);
}

size_t V8Runtime::size(const jsi::Array &arr) {
  IsolateLocker isolate_locker(this);
  v8::Local<v8::Array> array = v8::Local<v8::Array>::Cast(objectRef(arr));
  return array->Length();
}

jsi::Value V8Runtime::getValueAtIndex(const jsi::Array &arr, size_t i) {
  if (i > std::numeric_limits<uint32_t>::max()) {
    throw makeJSINativeException("Array index out of range");
  }
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::TryCatch trycatch(isolate);
  v8::Local<v8::Array> array = v8::Local<v8::Array>::Cast(objectRef(arr));
  v8::Local<v8::Value> result;
  if (!array->Get(GetContextLocal(), static_cast<uint32_t>(i)).ToLocal(&result)) {
    if (trycatch.HasCaught()) {
      ReportException(&trycatch);
    }
    throw jsi::JSError(*this, "V8Runtime::getValueAtIndex failed.");
  }
  return createValueInternal(isolate, result);
}

void V8Runtime::setValueAtIndexImpl(JSI_CONST_10 jsi::Array &arr, size_t i, const jsi::Value &value) {
  if (i > std::numeric_limits<uint32_t>::max()) {
    throw makeJSINativeException("Array index out of range");
  }
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::TryCatch trycatch(isolate);
  v8::Local<v8::Array> array = v8::Local<v8::Array>::Cast(objectRef(arr));
  (void)array->Set(GetContextLocal(), static_cast<uint32_t>(i), valueReferenceInternal(isolate, value));
  if (trycatch.HasCaught()) {
    ReportException(&trycatch);
  }
}

jsi::Function V8Runtime::createFunctionFromHostFunction(
    const jsi::PropNameID &name,
    unsigned int paramCount,
    jsi::HostFunctionType func) {
  IsolateLocker isolate_locker(this);
  ReleaseCollectedHostObjects();

  v8::Isolate *isolate = GetIsolate();
  auto hostFunctionProxy = std::make_unique<HostFunctionProxy>(*this, std::move(func));

  v8::Local<v8::Function> newFunction;
  if (!v8::Function::New(
           GetContextLocal(),
           HostFunctionProxy::HostFunctionCallback,
           v8::External::New(isolate, hostFunctionProxy.get()),
           paramCount)
           .ToLocal(&newFunction)) {
    throw jsi::JSError(*this, "Creation of HostFunction failed.");
  }

  v8::Local<v8::Value> nameVal = valueRef(name);
  if (nameVal->IsString()) {
    newFunction->SetName(nameVal.As<v8::String>());
  }

  AddHostObjectLifetimeTracker(
      std::make_unique<HostObjectLifetimeTracker>(*this, newFunction, std::move(hostFunctionProxy)));

  return make<jsi::Object>(V8PersistentValue::make(isolate, newFunction)).getFunction(*this);
}

bool V8Runtime::isHostFunction(const jsi::Function &obj) const {
  std::abort();
  return false;
}

jsi::HostFunctionType &V8Runtime::getHostFunction(const jsi::Function &obj) {
  std::abort();
}

#if JSI_VERSION >= 18
jsi::Object V8Runtime::createObjectWithPrototype(const jsi::Value &prototype) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  return make<jsi::Object>(
      V8PersistentValue::make(isolate, v8::Object::New(isolate, valueReferenceInternal(isolate, prototype), nullptr, nullptr, 0)));
}
#endif

namespace {
std::string getFunctionName(v8::Isolate *isolate, v8::Local<v8::Function> func) {
  std::string functionNameStr;
  v8::Local<v8::Value> nameVal = func->GetName();
  if (!nameVal.IsEmpty() && nameVal->IsString()) {
    v8::Local<v8::String> functionNameV8Str = nameVal.As<v8::String>();
    size_t functionNameLength = functionNameV8Str->Utf8LengthV2(isolate);
    if (functionNameLength > 0) {
      functionNameStr.resize(functionNameLength);
      // V8 14.6: capacity excludes the terminator.
      functionNameV8Str->WriteUtf8V2(isolate, functionNameStr.data(), functionNameStr.size());
    }
  }

  if (functionNameStr.empty()) {
    v8::Local<v8::Value> inferredVal = func->GetInferredName();
    if (!inferredVal.IsEmpty() && inferredVal->IsString()) {
      v8::Local<v8::String> functionNameV8Str = inferredVal.As<v8::String>();
      size_t functionNameLength = functionNameV8Str->Utf8LengthV2(isolate);
      if (functionNameLength > 0) {
        functionNameStr.resize(functionNameLength);
        // V8 14.6: capacity excludes the terminator.
        functionNameV8Str->WriteUtf8V2(isolate, functionNameStr.data(), functionNameStr.size());
      }
    }
  }

  if (functionNameStr.empty()) {
    functionNameStr = "<anonymous>";
  }

  return functionNameStr;
}

struct CallDepthGuard {
  size_t &depth;
  explicit CallDepthGuard(size_t &d) noexcept : depth(d) {
    ++depth;
  }
  ~CallDepthGuard() {
    --depth;
  }
};
} // namespace

jsi::Value
V8Runtime::call(const jsi::Function &jsiFunc, const jsi::Value &jsThis, const jsi::Value *args, size_t count) {
  if (count > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw makeJSINativeException("Argument count exceeds maximum supported by V8");
  }
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::Local<v8::Function> func = v8::Local<v8::Function>::Cast(objectRef(jsiFunc));

  thread_local size_t callDepth = 0;
  const bool traceVerbose = TRACEV8RUNTIME_ENABLED(TRACE_LEVEL_VERBOSE);
  const bool traceNested = callDepth > 0 && TRACEV8RUNTIME_ENABLED(TRACE_LEVEL_WARNING);
  std::string functionName;
  if (traceVerbose || traceNested) {
    functionName = getFunctionName(isolate, func);
    if (traceNested) {
      TRACEV8RUNTIME_WARNING(
          "CallFunctionNested",
          TraceLoggingString(functionName.c_str(), "name"),
          TraceLoggingString("Nested calls to JavaScript functions can be problematic !", "message"));
    }
    if (traceVerbose) {
      TRACEV8RUNTIME_VERBOSE(
          "CallFunction", TraceLoggingString(functionName.c_str(), "name"), TraceLoggingString("start", "op"));
    }
  }
  CallDepthGuard depthGuard(callDepth);

  constexpr size_t kStackArgsCount = 8;
  v8::Local<v8::Value> stackArgv[kStackArgsCount];
  std::unique_ptr<v8::Local<v8::Value>[]> heapArgv;
  v8::Local<v8::Value> *argv = stackArgv;
  if (count > kStackArgsCount) {
    heapArgv = std::make_unique<v8::Local<v8::Value>[]>(count);
    argv = heapArgv.get();
  }
  for (size_t i = 0; i < count; i++) {
    argv[i] = valueReferenceInternal(isolate, args[i]);
  }

  v8::TryCatch trycatch(isolate);
  v8::MaybeLocal<v8::Value> result = func->Call(
      GetContextLocal(), valueReferenceInternal(isolate, jsThis), static_cast<int>(count), argv);

  if (trycatch.HasCaught()) {
    ReportException(&trycatch);
  }

  if (traceVerbose) {
    TRACEV8RUNTIME_VERBOSE(
        "CallFunction", TraceLoggingString(functionName.c_str(), "name"), TraceLoggingString("end", "op"));
  }

  // Call can return empty if terminated without an exception
  v8::Local<v8::Value> localResult;
  if (!result.ToLocal(&localResult)) {
    return jsi::Value::undefined();
  }
  return createValueInternal(isolate, localResult);
}

jsi::Value V8Runtime::callAsConstructor(const jsi::Function &jsiFunc, const jsi::Value *args, size_t count) {
  if (count > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw makeJSINativeException("Argument count exceeds maximum supported by V8");
  }
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::Local<v8::Function> func = v8::Local<v8::Function>::Cast(objectRef(jsiFunc));

  const bool traceVerbose = TRACEV8RUNTIME_ENABLED(TRACE_LEVEL_VERBOSE);
  std::string functionName;
  if (traceVerbose) {
    functionName = getFunctionName(isolate, func);
    TRACEV8RUNTIME_VERBOSE(
        "CallConstructor", TraceLoggingString(functionName.c_str(), "name"), TraceLoggingString("start", "op"));
  }

  constexpr size_t kStackArgsCount = 8;
  v8::Local<v8::Value> stackArgv[kStackArgsCount];
  std::unique_ptr<v8::Local<v8::Value>[]> heapArgv;
  v8::Local<v8::Value> *argv = stackArgv;
  if (count > kStackArgsCount) {
    heapArgv = std::make_unique<v8::Local<v8::Value>[]>(count);
    argv = heapArgv.get();
  }
  for (size_t i = 0; i < count; i++) {
    argv[i] = valueReferenceInternal(isolate, args[i]);
  }

  v8::TryCatch trycatch(isolate);
  v8::Local<v8::Object> newObject;
  if (!func->NewInstance(GetContextLocal(), static_cast<int>(count), argv).ToLocal(&newObject)) {
    if (trycatch.HasCaught()) {
      ReportException(&trycatch);
    }
    throw jsi::JSError(*this, "Object construction failed!!");
  }

  if (trycatch.HasCaught()) {
    ReportException(&trycatch);
  }

  if (traceVerbose) {
    TRACEV8RUNTIME_VERBOSE(
        "CallConstructor", TraceLoggingString(functionName.c_str(), "name"), TraceLoggingString("end", "op"));
  }

  return createValueInternal(isolate, newObject);
}

bool V8Runtime::strictEquals(const jsi::String &a, const jsi::String &b) const {
  IsolateLocker isolate_locker(this);
  return stringRef(a)->StrictEquals(stringRef(b));
}

bool V8Runtime::strictEquals(const jsi::Object &a, const jsi::Object &b) const {
  IsolateLocker isolate_locker(this);
  return objectRef(a)->StrictEquals(objectRef(b));
}

bool V8Runtime::strictEquals(const jsi::Symbol &a, const jsi::Symbol &b) const {
  IsolateLocker isolate_locker(this);
  return symbolRef(a)->StrictEquals(symbolRef(b));
}

#if JSI_VERSION >= 6
bool V8Runtime::strictEquals(const jsi::BigInt &a, const jsi::BigInt &b) const {
  IsolateLocker isolate_locker(this);
  return bigIntRef(a)->StrictEquals(bigIntRef(b));
}
#endif

bool V8Runtime::instanceOf(const jsi::Object &o, const jsi::Function &f) {
  IsolateLocker isolate_locker(this);
  return objectRef(o)->InstanceOf(GetContextLocal(), objectRef(f)).ToChecked();
}

#if JSI_VERSION >= 17
void V8Runtime::setPrototypeOf(const jsi::Object &object, const jsi::Value &prototype) {
  IsolateLocker isolate_locker(this);
  // V8 14.6: prototype accessors use the V2 API.
  (void)objectRef(object)->SetPrototypeV2(GetContextLocal(), valueReferenceInternal(GetIsolate(), prototype));
}

jsi::Value V8Runtime::getPrototypeOf(const jsi::Object &object) {
  IsolateLocker isolate_locker(this);
  // V8 14.6: prototype accessors use the V2 API.
  return createValueInternal(GetIsolate(), objectRef(object)->GetPrototypeV2());
}
#endif

#if JSI_VERSION >= 11
void V8Runtime::setExternalMemoryPressure(const jsi::Object &obj, size_t amount) {
  // TODO: implement this
}
#endif

#if JSI_VERSION >= 14
std::u16string V8Runtime::utf16(const jsi::String &str) {
  IsolateLocker isolate_locker(this);
  return JSStringToStlU16String(GetIsolate(), stringRef(str));
}

std::u16string V8Runtime::utf16(const jsi::PropNameID &sym) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  v8::Local<v8::Value> val = valueRef(sym);
  if (val->IsString()) {
    return JSStringToStlU16String(isolate, val.As<v8::String>());
  }
  if (val->IsSymbol()) {
    v8::Local<v8::Value> desc = val.As<v8::Symbol>()->Description(isolate);
    if (desc->IsString()) {
      return JSStringToStlU16String(isolate, desc.As<v8::String>());
    }
  }
  return {};
}
#endif

#if JSI_VERSION >= 16
void V8Runtime::getStringData(
    const jsi::String &str,
    void *ctx,
    void (*cb)(void *ctx, bool ascii, const void *data, size_t num)) {
  return Runtime::getStringData(str, ctx, cb);
}

void V8Runtime::getPropNameIdData(
    const jsi::PropNameID &sym,
    void *ctx,
    void (*cb)(void *ctx, bool ascii, const void *data, size_t num)) {
  return Runtime::getPropNameIdData(sym, ctx, cb);
}
#endif

#if JSI_VERSION >= 8
facebook::jsi::BigInt V8Runtime::createBigIntFromInt64(int64_t val) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  return make<facebook::jsi::BigInt>(V8PersistentValue::make(isolate, v8::BigInt::New(isolate, val)));
}

facebook::jsi::BigInt V8Runtime::createBigIntFromUint64(uint64_t val) {
  IsolateLocker isolate_locker(this);
  v8::Isolate *isolate = GetIsolate();
  return make<facebook::jsi::BigInt>(V8PersistentValue::make(isolate, v8::BigInt::NewFromUnsigned(isolate, val)));
}

bool V8Runtime::bigintIsInt64(const facebook::jsi::BigInt &val) {
  IsolateLocker isolate_locker(this);
  bool lossless{true};
  (void)bigIntRef(val)->Int64Value(&lossless);
  return lossless;
}

bool V8Runtime::bigintIsUint64(const facebook::jsi::BigInt &val) {
  IsolateLocker isolate_locker(this);
  bool lossless{true};
  (void)bigIntRef(val)->Uint64Value(&lossless);
  return lossless;
}

uint64_t V8Runtime::truncate(const facebook::jsi::BigInt &val) {
  IsolateLocker isolate_locker(this);
  return bigIntRef(val)->Uint64Value(nullptr);
}

constexpr inline uint32_t maxCharsPerDigitInRadix(int32_t radix) {
  // To compute the lower bound of bits in a BigIntDigitType "covered" by a
  // char. For power of 2 radixes, it is known (exactly) that each character
  // covers log2(radix) bits. For non-power of 2 radixes, a lower bound is
  // log2(greatest power of 2 that is less than radix).
  uint32_t minNumBitsPerChar = radix < 4 ? 1 : radix < 8 ? 2 : radix < 16 ? 3 : radix < 32 ? 4 : 5;

  // With minNumBitsPerChar being the lower bound estimate of how many bits each
  // char can represent, the upper bound of how many chars "fit" in a bigint
  // digit is ceil(sizeofInBits(bigint digit) / minNumBitsPerChar).
  return (static_cast<uint32_t>(sizeof(uint64_t) * 8) + minNumBitsPerChar - 1u) / minNumBitsPerChar;
}

// Make a 64-bit integer from a high / low pair of 32-bit integers.
constexpr inline uint64_t Make_64(uint32_t High, uint32_t Low) {
  return (static_cast<uint64_t>(High) << 32) | static_cast<uint64_t>(Low);
}

facebook::jsi::String V8Runtime::bigintToString(const facebook::jsi::BigInt &val, int radix) {
  IsolateLocker isolate_locker(this);
  if (radix < 2 || radix > 36) {
    throw makeJSINativeException("Invalid radix ", radix, " to BigInt.toString");
  }

  v8::Isolate *isolate = GetIsolate();
  v8::Local<v8::BigInt> bigint = bigIntRef(val);
  int wordCount = bigint->WordCount();
  uint64_t stackWords[8]{};
  std::unique_ptr<uint64_t[]> heapWords;
  uint64_t *words = stackWords;
  if (wordCount > static_cast<int>(std::size(stackWords))) {
    heapWords = std::make_unique<uint64_t[]>(static_cast<size_t>(wordCount));
    words = heapWords.get();
  }
  int32_t signBit{};
  bigint->ToWordsArray(&signBit, &wordCount, words);

  if (wordCount == 0) {
    v8::Local<v8::String> zero =
        v8::String::NewFromOneByte(isolate, reinterpret_cast<const uint8_t *>("0"), v8::NewStringType::kNormal, 1)
            .ToLocalChecked();
    return make<jsi::String>(V8PersistentValue::make(isolate, zero));
  }

  // Avoid thrashing the heap by pre-allocating the largest possible string
  // returned by this function. The "1" below is to account for a possible "-"
  // sign.
  std::string digits;
  digits.reserve(1 + static_cast<size_t>(wordCount) * maxCharsPerDigitInRadix(radix));

  // Use 32-bit values for calculations to get 64-bit results.
  // For little-endian machines we just cast the words array.
  // TODO: Add support for big-endian.
  uint32_t *halfWords = reinterpret_cast<uint32_t *>(words);
  size_t count = static_cast<size_t>(wordCount) * 2;
  while (count > 0 && halfWords[count - 1] == 0) {
    --count;
  }

  const uint32_t divisor = static_cast<uint32_t>(radix);
  uint64_t word0 = words[0];

  do {
    uint32_t remainder = 0;
    // We rewrite the halfWords array as we divide it by radix.
    if (count <= 2) {
      remainder = static_cast<uint32_t>(word0 % divisor);
      word0 = word0 / divisor;
    } else {
      for (size_t i = count; i > 0; --i) {
        const uint64_t partialDividend = Make_64(remainder, halfWords[i - 1]);
        halfWords[i - 1] = static_cast<uint32_t>(partialDividend / divisor);
        remainder = static_cast<uint32_t>(partialDividend % divisor);
      }
      while (count > 2 && halfWords[count - 1] == 0) {
        --count;
      }
      if (count <= 2) {
        word0 = words[0];
      }
    }

    digits.push_back(remainder < 10 ? static_cast<char>('0' + remainder) : static_cast<char>('a' + remainder - 10));
  } while (count > 2 || word0 != 0);

  if (signBit) {
    digits.push_back('-');
  }

  std::reverse(digits.begin(), digits.end());
  if (digits.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
    throw makeJSINativeException("BigInt string length exceeds maximum supported by V8");
  }
  v8::Local<v8::String> v8string;
  if (!v8::String::NewFromOneByte(
           isolate,
           reinterpret_cast<const uint8_t *>(digits.data()),
           v8::NewStringType::kNormal,
           static_cast<int>(digits.size()))
           .ToLocal(&v8string)) {
    throw jsi::JSError(*this, "V8 string creation failed.");
  }
  return make<jsi::String>(V8PersistentValue::make(isolate, v8string));
}
#endif

class NativeStateHolder final {
 public:
  NativeStateHolder(
      v8::Isolate *isolate,
      v8::Local<v8::Object> v8Object,
      std::shared_ptr<facebook::jsi::NativeState> nativeState) noexcept
      : v8WeakObject_(isolate, v8Object), nativeState_(std::move(nativeState)) {
    v8WeakObject_.SetWeak(
        this,
        [](const v8::WeakCallbackInfo<NativeStateHolder> &data) { delete data.GetParameter(); },
        v8::WeakCallbackType::kParameter);
  }

  const std::shared_ptr<facebook::jsi::NativeState> &getNativeState() const noexcept {
    return nativeState_;
  }

  void setNativeState(std::shared_ptr<facebook::jsi::NativeState> nativeState) noexcept {
    nativeState_ = std::move(nativeState);
  }

 private:
  v8::Global<v8::Object> v8WeakObject_;
  std::shared_ptr<facebook::jsi::NativeState> nativeState_;
};

#if JSI_VERSION >= 7
bool V8Runtime::hasNativeState(const facebook::jsi::Object &obj) {
  IsolateLocker isolate_locker(this);
  v8::Local<v8::Object> v8Object = objectRef(obj);
  v8::Maybe<bool> result = v8Object->HasPrivate(GetContextLocal(), nativeStateKey());
  return result.FromMaybe(false);
}

std::shared_ptr<facebook::jsi::NativeState> V8Runtime::getNativeState(const facebook::jsi::Object &obj) {
  IsolateLocker isolate_locker(this);
  v8::Local<v8::Object> v8Object = objectRef(obj);
  NativeStateHolder *holder = getNativeStateHolder(v8Object);
  return holder ? holder->getNativeState() : nullptr;
}

void V8Runtime::setNativeState(
    const facebook::jsi::Object &obj,
    std::shared_ptr<facebook::jsi::NativeState> nativeState) {
  IsolateLocker isolate_locker(this);
  v8::Local<v8::Object> v8Object = objectRef(obj);
  NativeStateHolder *holder = getNativeStateHolder(v8Object);
  if (holder) {
    holder->setNativeState(std::move(nativeState));
  } else {
    holder = new NativeStateHolder(GetIsolate(), v8Object, std::move(nativeState));
    v8::Local<v8::External> external = v8::External::New(GetIsolate(), holder);
    v8Object->SetPrivate(GetContextLocal(), nativeStateKey(), external).Check();
  }
}

NativeStateHolder *V8Runtime::getNativeStateHolder(v8::Local<v8::Object> v8Object) {
  v8::MaybeLocal<v8::Value> maybeValue = v8Object->GetPrivate(GetContextLocal(), nativeStateKey());
  if (maybeValue.IsEmpty()) {
    return nullptr;
  }
  v8::Local<v8::Value> val = maybeValue.ToLocalChecked();
  if (!val->IsExternal()) {
    return nullptr;
  }
  v8::Local<v8::External> external = val.As<v8::External>();
  return static_cast<NativeStateHolder *>(external->Value());
}

#endif

#if JSI_VERSION >= 9
facebook::jsi::ArrayBuffer V8Runtime::createArrayBuffer(std::shared_ptr<facebook::jsi::MutableBuffer> buffer) {
  IsolateLocker isolate_locker(this);

  void *data = buffer->data();
  size_t length = buffer->size();
  auto bufferPtr =
      data != nullptr ? std::make_unique<std::shared_ptr<facebook::jsi::MutableBuffer>>(std::move(buffer)) : nullptr;
  std::unique_ptr<v8::BackingStore> backingStore = v8::ArrayBuffer::NewBackingStore(
      data,
      length,
      [](void * /*data*/, size_t /*length*/, void *deleterData) {
        if (deleterData != nullptr) {
          delete static_cast<std::shared_ptr<facebook::jsi::MutableBuffer> *>(deleterData);
        }
      },
      bufferPtr.release());

  v8::Local<v8::ArrayBuffer> arrayBuffer = v8::ArrayBuffer::New(GetIsolate(), std::move(backingStore));
  if (data == nullptr) {
    arrayBuffer->Detach(v8::Local<v8::Value>()).Check();
  }

  return make<jsi::Object>(V8PersistentValue::make(GetIsolate(), arrayBuffer)).getArrayBuffer(*this);
}
#endif

jsi::Value V8Runtime::createValueInternal(v8::Isolate *isolate, v8::Local<v8::Value> value) const {
  if (value.IsEmpty()) {
    return jsi::Value(nullptr);
  }
  if (value->IsNumber()) {
    return jsi::Value(value.As<v8::Number>()->Value());
  } else if (value->IsObject()) {
    return make<jsi::Object>(V8PersistentValue::make(isolate, value));
  } else if (value->IsUndefined()) {
    return jsi::Value();
  } else if (value->IsBoolean()) {
    return jsi::Value(value.As<v8::Boolean>()->Value());
  } else if (value->IsNull()) {
    return jsi::Value(nullptr);
  } else if (value->IsString()) {
    return make<jsi::String>(V8PersistentValue::make(isolate, value));
  } else if (value->IsSymbol()) {
    return make<jsi::Symbol>(V8PersistentValue::make(isolate, value));
#if JSI_VERSION >= 6
  } else if (value->IsBigInt()) {
    return make<jsi::BigInt>(V8PersistentValue::make(isolate, value));
#endif
  } else {
    // What are you?
    std::abort();
  }
}

jsi::Value V8Runtime::createLocalValue(v8::Local<v8::Value> value, V8LocalValue &slot) const {
  if (value.IsEmpty()) {
    return jsi::Value(nullptr);
  }
  if (value->IsNumber()) {
    return jsi::Value(value.As<v8::Number>()->Value());
  } else if (value->IsObject()) {
    slot.reset(value);
    return make<jsi::Object>(&slot);
  } else if (value->IsUndefined()) {
    return jsi::Value();
  } else if (value->IsBoolean()) {
    return jsi::Value(value.As<v8::Boolean>()->Value());
  } else if (value->IsNull()) {
    return jsi::Value(nullptr);
  } else if (value->IsString()) {
    slot.reset(value);
    return make<jsi::String>(&slot);
  } else if (value->IsSymbol()) {
    slot.reset(value);
    return make<jsi::Symbol>(&slot);
#if JSI_VERSION >= 6
  } else if (value->IsBigInt()) {
    slot.reset(value);
    return make<jsi::BigInt>(&slot);
#endif
  } else {
    // What are you?
    std::abort();
  }
}

jsi::Value V8Runtime::createValue(v8::Local<v8::Value> value) const {
  IsolateLocker isolate_locker(this);
  return createValueInternal(GetIsolate(), value);
}

v8::Local<v8::Value> V8Runtime::valueReferenceInternal(v8::Isolate *isolate, const jsi::Value &value) const {
  if (value.isNumber()) {
    return v8::Number::New(isolate, value.getNumber());
  } else if (value.isUndefined()) {
    return v8::Undefined(isolate);
  } else if (value.isNull()) {
    return v8::Null(isolate);
  } else if (value.isBool()) {
    return v8::Boolean::New(isolate, value.getBool());
  } else if (
      value.isObject() || value.isString() || value.isSymbol()
#if JSI_VERSION >= 6
      || value.isBigInt()
#endif
  ) {
    return static_cast<const V8PointerValueBase *>(getPointerValue(value))->get(isolate);
  } else {
    // What are you?
    std::abort();
  }
}

v8::Local<v8::Value> V8Runtime::valueReference(const jsi::Value &value) {
  return valueReferenceInternal(GetIsolate(), value);
}

// Adopted from Node.js code
/*static*/ V8Runtime *V8Runtime::GetCurrent(v8::Local<v8::Context> context) noexcept {
  if (/*UNLIKELY*/ context.IsEmpty()) {
    return nullptr;
  }
  if (/*UNLIKELY*/
      context->GetNumberOfEmbedderDataFields() <= ContextEmbedderIndex::ContextTag) {
    return nullptr;
  }
  if (/*UNLIKELY*/ (
      context->GetAlignedPointerFromEmbedderData(ContextEmbedderIndex::ContextTag) !=
      V8Runtime::RuntimeContextTagPtr)) {
    return nullptr;
  }
  return static_cast<V8Runtime *>(context->GetAlignedPointerFromEmbedderData(ContextEmbedderIndex::Runtime));
}

bool V8Runtime::HasUnhandledPromiseRejection() noexcept {
  return !!last_unhandled_promise_;
}

std::unique_ptr<UnhandledPromiseRejection> V8Runtime::GetAndClearLastUnhandledPromiseRejection() noexcept {
  return std::exchange(last_unhandled_promise_, nullptr);
}

// Adopted from V8 d8 utility code
/*static*/ void V8Runtime::PromiseRejectCallback(v8::PromiseRejectMessage data) {
  // V8 14.6: reject/resolve-after-resolved events are no longer emitted.
  v8::Local<v8::Promise> promise = data.GetPromise();
  v8::Isolate *isolate = v8::Isolate::GetCurrent();
  v8::MaybeLocal<v8::Context> context = promise->GetCreationContext();

  if (context.IsEmpty()) {
    return;
  }

  V8Runtime *runtime = V8Runtime::GetCurrent(context.ToLocalChecked());
  if (!runtime) {
    return;
  }

  if (data.GetEvent() == v8::kPromiseHandlerAddedAfterReject) {
    runtime->RemoveUnhandledPromise(promise);
    return;
  }

  isolate->SetCaptureStackTraceForUncaughtExceptions(true);
  v8::Local<v8::Value> exception = data.GetValue();
  v8::Local<v8::Message> message;
  // Assume that all objects are stack-traces.
  if (exception->IsObject()) {
    message = v8::Exception::CreateMessage(isolate, exception);
  }
  if (!exception->IsNativeError() && (message.IsEmpty() || message->GetStackTrace().IsEmpty())) {
    // If there is no real Error object, manually throw and catch a stack trace.
    v8::TryCatch try_catch(isolate);
    try_catch.SetVerbose(true);
    isolate->ThrowException(v8::Exception::Error(v8::String::NewFromUtf8Literal(isolate, "Unhandled Promise.")));
    message = try_catch.Message();
    exception = try_catch.Exception();
  }

  runtime->SetUnhandledPromise(promise, message, exception);
}

// Adopted from V8 d8 utility code
void V8Runtime::SetUnhandledPromise(
    v8::Local<v8::Promise> promise,
    v8::Local<v8::Message> message,
    v8::Local<v8::Value> exception) {
  if (ignore_unhandled_promises_)
    return;
  // V8 14.6: promises no longer expose their isolate.
  DCHECK_EQ(v8::Isolate::GetCurrent(), GetIsolate());
  last_unhandled_promise_ = std::make_unique<UnhandledPromiseRejection>(UnhandledPromiseRejection{
      v8::Global<v8::Promise>(GetIsolate(), promise),
      v8::Global<v8::Message>(GetIsolate(), message),
      v8::Global<v8::Value>(GetIsolate(), exception)});
}

// Adopted from V8 d8 utility code
void V8Runtime::RemoveUnhandledPromise(v8::Local<v8::Promise> promise) {
  if (ignore_unhandled_promises_)
    return;
  // Remove handled promises from the list
  // V8 14.6: promises no longer expose their isolate.
  DCHECK_EQ(v8::Isolate::GetCurrent(), GetIsolate());
  if (last_unhandled_promise_ && last_unhandled_promise_->promise.Get(GetIsolate()) == promise) {
    last_unhandled_promise_.reset();
  }
}

//=============================================================================
// Make V8 JSI runtime
//=============================================================================

V8JSI_EXPORT std::unique_ptr<jsi::Runtime> __cdecl makeV8Runtime(V8RuntimeArgs &&args) {
  return std::make_unique<V8Runtime>(std::move(args));
}

#if defined(_WIN32) && defined(V8JSI_ENABLE_INSPECTOR)
void openInspector(jsi::Runtime &runtime) {
  V8Runtime &v8Runtime = reinterpret_cast<V8Runtime &>(runtime);
  std::shared_ptr<inspector::Agent> inspector_agent = v8Runtime.getInspectorAgent();
  if (inspector_agent) {
    inspector_agent->start();
  }
}

void openInspectors_toberemoved() {
  inspector::Agent::startAll();
}
#endif

} // namespace v8runtime
