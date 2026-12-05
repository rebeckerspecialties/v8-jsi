// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.
#include <gtest/gtest.h>
#include <jsi/jsi.h>
#include <algorithm>
#include <thread>
#include "jsi/test/testlib.h"
#include "node-api-jsi/ApiLoaders/V8Api.h"
#include "node-api-jsi/NodeApiJsiRuntime.h"
#include "public/ScriptStore.h"
#include "public/V8JsiRuntime.h"
#include "public/v8_api.h"
#include <jsi/instrumentation.h>

using namespace Microsoft::NodeApiJsi;

namespace facebook::jsi {

bool isAbiRuntime() { return false; }

std::vector<facebook::jsi::RuntimeFactory> runtimeGenerators() {
  return std::vector<facebook::jsi::RuntimeFactory>{
#if defined(JSI_V8_IMPL)
      []() -> std::unique_ptr<facebook::jsi::Runtime> {
        v8runtime::V8RuntimeArgs args;
        args.flags.explicitMicrotaskPolicy = true;
        args.flags.enableGCApi = true;
        return v8runtime::makeV8Runtime(std::move(args));
      },
#endif
#if defined(_WIN32) // Node-API not supported on POSIX (LibLoader not implemented)
      []() -> std::unique_ptr<facebook::jsi::Runtime> {
        V8Api *v8Api = V8Api::fromLib();
        V8Api::setCurrent(v8Api);

        jsr_config config{};
        jsr_runtime runtime{};
        napi_env env{};
        v8Api->jsr_create_config(&config);
        v8Api->jsr_config_enable_gc_api(config, true);
        v8Api->jsr_create_runtime(config, &runtime);
        v8Api->jsr_delete_config(config);
        v8Api->jsr_runtime_get_node_api_env(runtime, &env);

        NodeApiEnvScope envScope{env};

        return makeNodeApiJsiRuntime(env, v8Api, [runtime]() { V8Api::current()->jsr_delete_runtime(runtime); });
      }
#endif
  };
};

} // namespace facebook::jsi

using namespace facebook::jsi;

namespace {

struct LifetimeStats {
  int64_t proxiesAllocated;
  int64_t proxiesFreed;
  int64_t trackersAllocated;
  int64_t trackersFreed;
};

// enableGCApi also enables the process-wide host proxy lifetime counters.
std::unique_ptr<Runtime> MakeLifetimeRuntime() {
  v8runtime::V8RuntimeArgs args;
  args.flags.enableGCApi = true;
  return v8runtime::makeV8Runtime(std::move(args));
}

// Reads the counters through a runtime that outlives the one under test.
LifetimeStats LifetimeSnapshot(Runtime &observer) {
  auto info = observer.instrumentation().getHeapInfo(false);
  return {
      info.at("v8jsi.hostProxiesAllocated"),
      info.at("v8jsi.hostProxiesFreed"),
      info.at("v8jsi.hostTrackersAllocated"),
      info.at("v8jsi.hostTrackersFreed")};
}

void ExpectAllReclaimed(Runtime &observer, LifetimeStats before) {
  auto after = LifetimeSnapshot(observer);
  EXPECT_EQ(after.proxiesAllocated - before.proxiesAllocated, after.proxiesFreed - before.proxiesFreed);
  EXPECT_EQ(after.trackersAllocated - before.trackersAllocated, after.trackersFreed - before.trackersFreed);
}

struct ReentrantCapture {
  ReentrantCapture(Runtime &runtime, bool &destroyed) : runtime(runtime), destroyed(destroyed) {}
  ~ReentrantCapture() {
    runtime.global().setProperty(runtime, "captureReleased", true);
    runtime.instrumentation().collectGarbage("reentrant capture release");
    destroyed = true;
  }
  Runtime &runtime;
  bool &destroyed;
};

void InstallReentrantFunction(Runtime &runtime, bool &destroyed) {
  auto capture = std::make_shared<ReentrantCapture>(runtime, destroyed);
  auto function = Function::createFromHostFunction(
      runtime,
      PropNameID::forAscii(runtime, "retained"),
      0,
      [capture](Runtime &, const Value &, const Value *, size_t) { return Value::undefined(); });
  runtime.global().setProperty(runtime, "retained", function);
}

// Like a TurboModule, returns a new host function for every property read.
struct FunctionFactory : HostObject {
  Value get(Runtime &runtime, const PropNameID &) override {
    return Function::createFromHostFunction(
        runtime,
        PropNameID::forAscii(runtime, "value"),
        0,
        [](Runtime &, const Value &, const Value *, size_t) { return Value(42); });
  }
};

struct QueuedTaskRunner : v8runtime::JSITaskRunner {
  void postTask(std::unique_ptr<v8runtime::JSITask> task) override {
    tasks.push_back(std::move(task));
  }
  size_t runAll() {
    size_t count = 0;
    while (!tasks.empty()) {
      auto task = std::move(tasks.front());
      tasks.erase(tasks.begin());
      task->run();
      ++count;
    }
    return count;
  }
  std::vector<std::unique_ptr<v8runtime::JSITask>> tasks;
};

// Creates a host function while being released, which reenters the release queue.
struct NestingCapture {
  NestingCapture(Runtime &runtime, int &active, int &maxActive, int &destroyed)
      : runtime(runtime), active(active), maxActive(maxActive), destroyed(destroyed) {}
  ~NestingCapture() {
    maxActive = std::max(maxActive, ++active);
    Function::createFromHostFunction(
        runtime,
        PropNameID::forAscii(runtime, "nested"),
        0,
        [](Runtime &, const Value &, const Value *, size_t) { return Value::undefined(); });
    --active;
    ++destroyed;
  }
  Runtime &runtime;
  int &active;
  int &maxActive;
  int &destroyed;
};

} // namespace

TEST(HostProxyLifetime, CollectedCaptureMayReenterRuntime) {
  auto observer = MakeLifetimeRuntime();
  auto before = LifetimeSnapshot(*observer);
  bool destroyed = false;
  auto runtime = MakeLifetimeRuntime();
  InstallReentrantFunction(*runtime, destroyed);
  runtime->instrumentation().collectGarbage("retained capture");
  EXPECT_FALSE(destroyed);
  runtime->global().setProperty(*runtime, "retained", Value::undefined());
  runtime->instrumentation().collectGarbage("unreachable capture");
  EXPECT_TRUE(destroyed);
  EXPECT_TRUE(runtime->global().getProperty(*runtime, "captureReleased").getBool());
  ExpectAllReclaimed(*observer, before);
}

TEST(HostProxyLifetime, TeardownCaptureMayReenterRuntime) {
  auto observer = MakeLifetimeRuntime();
  auto before = LifetimeSnapshot(*observer);
  bool destroyed = false;
  auto runtime = MakeLifetimeRuntime();
  InstallReentrantFunction(*runtime, destroyed);
  runtime.reset();
  EXPECT_TRUE(destroyed);
  ExpectAllReclaimed(*observer, before);
}

TEST(HostProxyLifetime, TeardownKeepsReleasedFunctionShellsAlive) {
  auto observer = MakeLifetimeRuntime();
  auto before = LifetimeSnapshot(*observer);
  bool calledReleasedFunction = false;
  auto runtime = MakeLifetimeRuntime();
  {
    auto peer = Function::createFromHostFunction(
        *runtime,
        PropNameID::forAscii(*runtime, "peer"),
        0,
        [](Runtime &, const Value &, const Value *, size_t) { return Value(42); });
    runtime->global().setProperty(*runtime, "peer", peer);
    auto capture = std::shared_ptr<int>(new int(0), [rt = runtime.get(), &calledReleasedFunction](int *value) {
      delete value;
      calledReleasedFunction = rt->global().getPropertyAsFunction(*rt, "peer").call(*rt).isUndefined();
    });
    auto function = Function::createFromHostFunction(
        *runtime,
        PropNameID::forAscii(*runtime, "retained"),
        0,
        [capture](Runtime &, const Value &, const Value *, size_t) { return Value::undefined(); });
    runtime->global().setProperty(*runtime, "retained", function);
  }
  runtime.reset();
  EXPECT_TRUE(calledReleasedFunction);
  ExpectAllReclaimed(*observer, before);
}

TEST(HostProxyLifetime, TeardownKeepsReleasedHostObjectShellsAlive) {
  struct Peer : HostObject {
    Value get(Runtime &, const PropNameID &) override {
      return Value(42);
    }
    void set(Runtime &, const PropNameID &, const Value &) override {}
    std::vector<PropNameID> getPropertyNames(Runtime &runtime) override {
      return PropNameID::names(runtime, "value");
    }
  };
  auto observer = MakeLifetimeRuntime();
  auto before = LifetimeSnapshot(*observer);
  bool accessedReleasedHostObject = false;
  auto runtime = MakeLifetimeRuntime();
  {
    runtime->global().setProperty(*runtime, "peer", Object::createFromHostObject(*runtime, std::make_shared<Peer>()));
    auto capture = std::shared_ptr<int>(new int(0), [rt = runtime.get(), &accessedReleasedHostObject](int *value) {
      delete value;
      auto peer = rt->global().getPropertyAsObject(*rt, "peer");
      bool readUndefined = peer.getProperty(*rt, "value").isUndefined();
      bool enumeratedNothing = peer.getPropertyNames(*rt).size(*rt) == 0;
      peer.setProperty(*rt, "value", 1);
      accessedReleasedHostObject = readUndefined && enumeratedNothing;
    });
    auto function = Function::createFromHostFunction(
        *runtime,
        PropNameID::forAscii(*runtime, "retained"),
        0,
        [capture](Runtime &, const Value &, const Value *, size_t) { return Value::undefined(); });
    runtime->global().setProperty(*runtime, "retained", function);
  }
  runtime.reset();
  EXPECT_TRUE(accessedReleasedHostObject);
  ExpectAllReclaimed(*observer, before);
}

TEST(HostProxyLifetime, HostObjectsAreReclaimed) {
  auto observer = MakeLifetimeRuntime();
  auto before = LifetimeSnapshot(*observer);
  auto runtime = MakeLifetimeRuntime();
  auto host = std::make_shared<HostObject>();
  std::weak_ptr<HostObject> weakHost = host;
  {
    auto object = Object::createFromHostObject(*runtime, host);
    host.reset();
    runtime->instrumentation().collectGarbage("retained host object");
    EXPECT_FALSE(weakHost.expired());
    EXPECT_TRUE(object.isHostObject(*runtime));
  }
  runtime->instrumentation().collectGarbage("unreachable host object");
  EXPECT_TRUE(weakHost.expired());
  ExpectAllReclaimed(*observer, before);
}

TEST(HostProxyLifetime, PropertyReadsReclaimProxiesAndTrackers) {
  auto observer = MakeLifetimeRuntime();
  auto baseline = LifetimeSnapshot(*observer);
  auto runtime = MakeLifetimeRuntime();
  {
    auto module = Object::createFromHostObject(*runtime, std::make_shared<FunctionFactory>());
    auto retained = module.getPropertyAsFunction(*runtime, "value");
    runtime->instrumentation().collectGarbage("lifetime test warmup");

    constexpr int64_t batchSize = 10000;
    for (size_t batch = 0; batch != 10; ++batch) {
      auto before = LifetimeSnapshot(*observer);
      for (int64_t i = 0; i != batchSize; ++i) {
        EXPECT_TRUE(module.getProperty(*runtime, "value").isObject());
      }
      runtime->instrumentation().collectGarbage("property read batch");
      auto after = LifetimeSnapshot(*observer);
      EXPECT_EQ(batchSize, after.proxiesAllocated - before.proxiesAllocated);
      EXPECT_EQ(batchSize, after.trackersAllocated - before.trackersAllocated);
      ExpectAllReclaimed(*observer, before);
      EXPECT_EQ(42, retained.call(*runtime).getNumber());
    }
  }
  runtime->instrumentation().collectGarbage("release retained module and function");
  ExpectAllReclaimed(*observer, baseline);
  runtime.reset();
  ExpectAllReclaimed(*observer, baseline);
}

TEST(HostProxyLifetime, UnforcedCollectionsReclaimProxies) {
  auto observer = MakeLifetimeRuntime();
  auto baseline = LifetimeSnapshot(*observer);
  auto taskRunner = std::make_shared<QueuedTaskRunner>();
  v8runtime::V8RuntimeArgs args;
  args.flags.enableGCApi = true;
  args.foreground_task_runner = taskRunner;
  auto runtime = v8runtime::makeV8Runtime(std::move(args));
  size_t tasksRun = 0;
  bool reclaimed = false;
  {
    auto module = Object::createFromHostObject(*runtime, std::make_shared<FunctionFactory>());
    // Read until V8 collects on its own; heap sizing decides when that happens.
    for (size_t i = 0; !reclaimed && i != 5000000; ++i) {
      EXPECT_TRUE(module.getProperty(*runtime, "value").isObject());
      if (i % 1000 == 999) {
        tasksRun += taskRunner->runAll();
        reclaimed = LifetimeSnapshot(*observer).proxiesFreed != baseline.proxiesFreed;
      }
    }
  }
  EXPECT_TRUE(reclaimed);
  EXPECT_LT(0u, tasksRun);
  runtime.reset();
  ExpectAllReclaimed(*observer, baseline);
}

TEST(HostProxyLifetime, PostedTaskReleasesCollectedWrappers) {
  auto observer = MakeLifetimeRuntime();
  auto baseline = LifetimeSnapshot(*observer);
  auto taskRunner = std::make_shared<QueuedTaskRunner>();
  v8runtime::V8RuntimeArgs args;
  args.flags.enableGCApi = true;
  args.foreground_task_runner = taskRunner;
  auto runtime = v8runtime::makeV8Runtime(std::move(args));
  {
    runtime->evaluateJavaScript(
        std::make_shared<StringBuffer>(
            "function churn() { for (let i = 0; i < 100; ++i) { globalThis.last = new Array(100000); } }"),
        "churn.js");
    auto churn = runtime->global().getPropertyAsFunction(*runtime, "churn");
    {
      auto module = Object::createFromHostObject(*runtime, std::make_shared<FunctionFactory>());
      for (size_t i = 0; i != 1000; ++i) {
        EXPECT_TRUE(module.getProperty(*runtime, "value").isObject());
      }
    }
    taskRunner->runAll();
    auto before = LifetimeSnapshot(*observer);
    size_t tasksRun = 0;
    bool reclaimed = false;
    // Only JS allocations from here on: no host wrapper creation or explicit collection.
    for (size_t i = 0; !reclaimed && i != 1000; ++i) {
      churn.call(*runtime);
      if (!taskRunner->tasks.empty()) {
        EXPECT_EQ(before.trackersFreed, LifetimeSnapshot(*observer).trackersFreed);
        tasksRun += taskRunner->runAll();
        before = LifetimeSnapshot(*observer);
        reclaimed = before.trackersFreed - baseline.trackersFreed == before.trackersAllocated - baseline.trackersAllocated;
      }
    }
    EXPECT_LT(0u, tasksRun);
    EXPECT_TRUE(reclaimed);
    ExpectAllReclaimed(*observer, baseline);
  }
  runtime.reset();
  ExpectAllReclaimed(*observer, baseline);
}

TEST(HostProxyLifetime, ReentrantCaptureBatchReleasesIteratively) {
  auto observer = MakeLifetimeRuntime();
  auto before = LifetimeSnapshot(*observer);
  auto runtime = MakeLifetimeRuntime();
  int active = 0;
  int maxActive = 0;
  int destroyed = 0;
  constexpr int batchSize = 100;
  for (int i = 0; i != batchSize; ++i) {
    auto capture = std::make_shared<NestingCapture>(*runtime, active, maxActive, destroyed);
    Function::createFromHostFunction(
        *runtime,
        PropNameID::forAscii(*runtime, "reentrant"),
        0,
        [capture](Runtime &, const Value &, const Value *, size_t) { return Value::undefined(); });
  }
  runtime->instrumentation().collectGarbage("reentrant capture batch");
  EXPECT_EQ(batchSize, destroyed);
  EXPECT_EQ(1, maxActive);
  runtime.reset();
  ExpectAllReclaimed(*observer, before);
}

TEST(HostProxyLifetime, CaptureMayDestroyAnotherRuntime) {
  auto observer = MakeLifetimeRuntime();
  auto before = LifetimeSnapshot(*observer);
  auto a = MakeLifetimeRuntime();
  std::shared_ptr<Runtime> b = MakeLifetimeRuntime();
  std::weak_ptr<Runtime> weakB = b;
  {
    auto module = Object::createFromHostObject(*b, std::make_shared<FunctionFactory>());
    for (size_t i = 0; i != 100; ++i) {
      EXPECT_TRUE(module.getProperty(*b, "value").isObject());
    }
  }
  {
    auto ownsB = Function::createFromHostFunction(
        *a,
        PropNameID::forAscii(*a, "ownsB"),
        0,
        [b](Runtime &, const Value &, const Value *, size_t) { return Value::undefined(); });
  }
  b.reset();
  EXPECT_FALSE(weakB.expired());
  // Collects B's wrappers and A's function together; releasing A's capture destroys B.
  a->instrumentation().collectGarbage("capture owns another runtime");
  EXPECT_TRUE(weakB.expired());
  a.reset();
  ExpectAllReclaimed(*observer, before);
}

TEST(HostProxyLifetime, RuntimeTeardownReclaimsReachableWrappers) {
  auto observer = MakeLifetimeRuntime();
  for (size_t iteration = 0; iteration != 5; ++iteration) {
    auto baseline = LifetimeSnapshot(*observer);
    auto runtime = MakeLifetimeRuntime();
    {
      auto module = Object::createFromHostObject(*runtime, std::make_shared<FunctionFactory>());
      runtime->global().setProperty(*runtime, "retainedModule", module);
      runtime->global().setProperty(*runtime, "retainedMethod", module.getProperty(*runtime, "value"));
    }
    EXPECT_EQ(2, LifetimeSnapshot(*observer).proxiesAllocated - baseline.proxiesAllocated);
    runtime.reset();
    ExpectAllReclaimed(*observer, baseline);
  }
}

TEST(Basic, CreateOneRuntimes) {
  v8runtime::V8RuntimeArgs args;
  args.flags.enableInspector = true;
  args.flags.enableGCApi = true; // It can be enabled only once per process and we need it later for Node-API tests.
  auto runtime = v8runtime::makeV8Runtime(std::move(args));

  runtime->evaluateJavaScript(std::make_unique<facebook::jsi::StringBuffer>("x = 1"), "");
  EXPECT_EQ(runtime->global().getProperty(*runtime, "x").getNumber(), 1);
}

TEST(Basic, CreateManyRuntimes) {
  for (size_t i = 0; i < 100; i++) {
    v8runtime::V8RuntimeArgs args;
    args.flags.enableInspector = true;
    auto runtime = v8runtime::makeV8Runtime(std::move(args));

    runtime->evaluateJavaScript(std::make_unique<facebook::jsi::StringBuffer>("x = 1"), "");
    EXPECT_EQ(runtime->global().getProperty(*runtime, "x").getNumber(), 1);
  }
}

TEST(Basic, MultiThreadIsolate) {
  v8runtime::V8RuntimeArgs args;
  args.flags.enableMultiThread = true;
  auto runtime = v8runtime::makeV8Runtime(std::move(args));

  runtime->evaluateJavaScript(
      std::make_unique<facebook::jsi::StringBuffer>("x = {1:2, '3':4, 5:'six', 'seven':['eight', 'nine']}"), "");

  Runtime &rt = *runtime;

  Object x = rt.global().getPropertyAsObject(rt, "x");
  EXPECT_EQ(x.getProperty(rt, "1").getNumber(), 2);

  std::vector<std::thread> vec_thr;
  for (size_t i = 0; i < 10; ++i) {
    vec_thr.push_back(std::thread([&]() {
      EXPECT_EQ(x.getProperty(rt, PropNameID::forAscii(rt, "1")).getNumber(), 2);
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
      EXPECT_EQ(x.getProperty(rt, "3").getNumber(), 4);
    }));
  }

  for (size_t i = 0; i < vec_thr.size(); ++i) {
    vec_thr.at(i).join();
  }
}

TEST(Basic, DestroyOnWorkerPreservesSiblingAndCreatingThreadReuse) {
  v8runtime::V8RuntimeArgs args;
  args.flags.enableMultiThread = true;
  auto first = v8runtime::makeV8Runtime(std::move(args));
  auto sibling = v8runtime::makeV8Runtime({});
  std::thread worker([runtime = std::move(first)]() mutable {
    EXPECT_EQ(runtime->evaluateJavaScript(std::make_shared<StringBuffer>("42"), "").getNumber(), 42);
    runtime.reset();
  });
  worker.join();
  EXPECT_EQ(sibling->evaluateJavaScript(std::make_shared<StringBuffer>("17"), "").getNumber(), 17);
  auto reused = v8runtime::makeV8Runtime({});
  sibling.reset();
  EXPECT_EQ(reused->evaluateJavaScript(std::make_shared<StringBuffer>("23"), "").getNumber(), 23);
}

TEST(Basic, DestroyLastRuntimeOnWorkerAllowsFreshRuntimeOnCreatingThread) {
  v8runtime::V8RuntimeArgs args;
  args.flags.enableMultiThread = true;
  auto runtime = v8runtime::makeV8Runtime(std::move(args));
  std::thread worker([runtime = std::move(runtime)]() mutable {
    EXPECT_EQ(runtime->evaluateJavaScript(std::make_shared<StringBuffer>("42"), "").getNumber(), 42);
    runtime.reset();
  });
  worker.join();
  auto fresh = v8runtime::makeV8Runtime({});
  EXPECT_EQ(fresh->evaluateJavaScript(std::make_shared<StringBuffer>("17"), "").getNumber(), 17);
}

#ifdef _WIN32 // Node-API not supported on POSIX (LibLoader not implemented)
TEST(Basic, CollectGarbageOutsideNodeApiScope) {
  auto api = V8Api::fromLib();
  V8Api::setCurrent(api);
  jsr_config config{};
  jsr_runtime runtime{};
  napi_env env{};
  ASSERT_EQ(api->jsr_create_config(&config), napi_ok);
  ASSERT_EQ(api->jsr_config_enable_gc_api(config, true), napi_ok);
  ASSERT_EQ(api->v8_config_enable_multithreading(config, true), napi_ok);
  ASSERT_EQ(api->jsr_create_runtime(config, &runtime), napi_ok);
  ASSERT_EQ(api->jsr_delete_config(config), napi_ok);
  ASSERT_EQ(api->jsr_runtime_get_node_api_env(runtime, &env), napi_ok);
  EXPECT_EQ(api->jsr_collect_garbage(env), napi_ok);
  EXPECT_EQ(api->jsr_delete_runtime(runtime), napi_ok);
}

TEST(Basic, MultiThreadIsolateNodeApi) {
  V8Api *v8Api = V8Api::fromLib();
  V8Api::setCurrent(v8Api);

  jsr_config config{};
  jsr_runtime runtime{};
  napi_env env{};
  v8Api->jsr_create_config(&config);
  v8Api->jsr_config_enable_gc_api(config, true);
  v8Api->v8_config_enable_multithreading(config, true);
  v8Api->jsr_create_runtime(config, &runtime);
  v8Api->jsr_delete_config(config);
  v8Api->jsr_runtime_get_node_api_env(runtime, &env);

  std::unique_ptr<facebook::jsi::Runtime> jsiRuntime;
  {
    NodeApiEnvScope envScope{env};
    jsiRuntime = makeNodeApiJsiRuntime(env, v8Api, [runtime]() { V8Api::current()->jsr_delete_runtime(runtime); });
  }

  jsiRuntime->evaluateJavaScript(
      std::make_unique<facebook::jsi::StringBuffer>("x = {1:2, '3':4, 5:'six', 'seven':['eight', 'nine']}"), "");

  Runtime &rt = *jsiRuntime;

  Object x = rt.global().getPropertyAsObject(rt, "x");
  EXPECT_EQ(x.getProperty(rt, "1").getNumber(), 2);

  std::vector<std::thread> vec_thr;
  for (size_t i = 0; i < 10; ++i) {
    vec_thr.push_back(std::thread([&]() {
      V8Api::setCurrent(v8Api);
      EXPECT_EQ(x.getProperty(rt, PropNameID::forAscii(rt, "1")).getNumber(), 2);
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
      EXPECT_EQ(x.getProperty(rt, "3").getNumber(), 4);
    }));
  }

  for (size_t i = 0; i < vec_thr.size(); ++i) {
    vec_thr.at(i).join();
  }
}
#endif

namespace {
class CacheBuffer final : public Buffer {
 public:
  explicit CacheBuffer(std::vector<uint8_t> bytes) : bytes_(std::move(bytes)) {}
  const uint8_t *data() const override { return bytes_.data(); }
  size_t size() const override { return bytes_.size(); }
 private:
  std::vector<uint8_t> bytes_;
};
class CacheStore final : public PreparedScriptStore {
 public:
  std::vector<uint8_t> bytes;
  int loads{0}, stores{0};
  std::shared_ptr<const Buffer> tryGetPreparedScript(
      const ScriptSignature &, const JSRuntimeSignature &, const char *) noexcept override {
    ++loads;
    return bytes.empty() ? nullptr : std::make_shared<CacheBuffer>(bytes);
  }
  void persistPreparedScript(std::shared_ptr<const Buffer> buffer,
      const ScriptSignature &, const JSRuntimeSignature &, const char *) noexcept override {
    ++stores;
    bytes.assign(buffer->data(), buffer->data() + buffer->size());
  }
};
}
TEST(LegacyCodeCache, MismatchedVersionAndFlagsRecompileFromSource) {
  // SerializedCodeData stores version and flag hashes at byte offsets 4 and 12.
  for (size_t offset : {4u, 12u}) {
    SCOPED_TRACE(offset);
    auto store = std::make_shared<CacheStore>();
    auto evaluate = [&](const char *source) {
      v8runtime::V8RuntimeArgs args;
      args.flags.enableGCApi = true;
      args.preparedScriptStore = store;
      auto runtime = v8runtime::makeV8Runtime(std::move(args));
      return runtime->evaluateJavaScript(std::make_shared<StringBuffer>(source), "cache.js").getNumber();
    };
    EXPECT_EQ(evaluate("17"), 17);
    ASSERT_EQ(store->stores, 1);
    ASSERT_GT(store->bytes.size(), 16u);
    // V8's source hash records length, not contents. A same-length source
    // makes cache acceptance observable independently of the rejection path.
    EXPECT_EQ(evaluate("42"), 17);
    store->bytes[offset] ^= 0xff;
    EXPECT_EQ(evaluate("42"), 42);
    EXPECT_EQ(store->loads, 3);
  }
}

TEST(LegacyInstrumentation, EtwEnabledRuntimePreservesMicrotasksAndExceptions) {
  v8runtime::V8RuntimeArgs args;
  args.flags.enableSystemInstrumentation = true;
  args.flags.enableJitTracing = true;
  args.flags.enableGCTracing = true;
  args.flags.enableMessageTracing = true;
  args.flags.enableGCApi = true;
  args.flags.explicitMicrotaskPolicy = true;
  auto runtime = v8runtime::makeV8Runtime(std::move(args));
  EXPECT_EQ(runtime->evaluateJavaScript(std::make_shared<StringBuffer>(
      "var result=0; Promise.resolve(42).then(x=>result=x); result"), "etw.js").getNumber(), 0);
  runtime->drainMicrotasks();
  EXPECT_EQ(runtime->global().getProperty(*runtime, "result").getNumber(), 42);
  EXPECT_THROW(runtime->evaluateJavaScript(std::make_shared<StringBuffer>(
      "throw new Error('instrumented exception')"), "etw-error.js"), JSError);
  EXPECT_EQ(runtime->evaluateJavaScript(std::make_shared<StringBuffer>("gc(); 42"), "etw-gc.js").getNumber(), 42);
}

TEST(LegacyHotpath, BigIntToStringMultiWordAndRadices) {
  v8runtime::V8RuntimeArgs args;
  auto runtime = v8runtime::makeV8Runtime(std::move(args));
  Runtime &rt = *runtime;

  const char *exprs[] = {
      "0n",
      "1n",
      "-1n",
      "9223372036854775807n",
      "-9223372036854775808n",
      "18446744073709551615n",
      "18446744073709551616n",
      "-18446744073709551616n",
      "(1n << 128n) + 1234567890123456789n",
      "-((1n << 192n) - 1n)",
      "(1n << 512n) + (1n << 257n) + 98765432109876543210987654321n",
      "-((1n << 1024n) + (1n << 600n) + 42n)",
  };
  const int radices[] = {2, 8, 10, 16, 36};

  for (const char *expr : exprs) {
    SCOPED_TRACE(expr);
    Value v = rt.evaluateJavaScript(std::make_shared<StringBuffer>(expr), "bigint.js");
    ASSERT_TRUE(v.isBigInt());
    BigInt bi = v.getBigInt(rt);
    for (int radix : radices) {
      SCOPED_TRACE(radix);
      std::string jsExpr = std::string("(") + expr + ").toString(" + std::to_string(radix) + ")";
      std::string expected =
          rt.evaluateJavaScript(std::make_shared<StringBuffer>(jsExpr), "bigint-str.js").getString(rt).utf8(rt);
      std::string actual = bi.toString(rt, radix).utf8(rt);
      EXPECT_EQ(actual, expected);
    }
  }

  BigInt zero = BigInt::fromInt64(rt, 0);
  EXPECT_THROW(zero.toString(rt, 1), JSIException);
  EXPECT_THROW(zero.toString(rt, 37), JSIException);
}

TEST(LegacyHotpath, HostFunctionStackAndHeapArgsAndLocalPromotion) {
  v8runtime::V8RuntimeArgs args;
  args.flags.enableGCApi = true;
  auto runtime = v8runtime::makeV8Runtime(std::move(args));
  Runtime &rt = *runtime;

  std::vector<Value> savedValues;
  Function jsEcho = rt.evaluateJavaScript(
                          std::make_shared<StringBuffer>(
                              "(function() { return arguments.length > 0 ? arguments[arguments.length - 1] : null; })"),
                          "echo.js")
                        .getObject(rt)
                        .getFunction(rt);

  Function hostFn = Function::createFromHostFunction(
      rt,
      PropNameID::forAscii(rt, "hostHot"),
      0,
      [&](Runtime &r, const Value &thisVal, const Value *argv, size_t count) -> Value {
        if (count > 0) {
          savedValues.emplace_back(r, thisVal);
          savedValues.emplace_back(r, argv[0]);
          savedValues.emplace_back(r, argv[count - 1]);
        }
        // Forward local stack-backed arguments directly back into JS without cloning.
        return jsEcho.callWithThis(r, thisVal.isObject() ? thisVal.getObject(r) : r.global(), argv, count);
      });
  rt.global().setProperty(rt, "hostHot", std::move(hostFn));

  for (size_t n : {0u, 1u, 8u, 9u, 64u, 256u}) {
    SCOPED_TRACE(n);
    std::string script =
        "(function(n) { var a = []; for (var i = 0; i < n; ++i) { "
        "a.push(i % 5 === 0 ? {k: i} : i % 5 === 1 ? ('s' + i) : i % 5 === 2 ? BigInt(i) : i % 5 === 3 ? Symbol('y' + i) : i); } "
        "return hostHot.apply({tag: n}, a); })(" +
        std::to_string(n) + ")";
    Value res = rt.evaluateJavaScript(std::make_shared<StringBuffer>(script), "call-args.js");
    if (n == 0) {
      EXPECT_TRUE(res.isNull());
    } else if ((n - 1) % 5 == 0) {
      EXPECT_EQ(res.getObject(rt).getProperty(rt, "k").getNumber(), static_cast<double>(n - 1));
    } else if ((n - 1) % 5 == 4) {
      EXPECT_EQ(res.getNumber(), static_cast<double>(n - 1));
    }
  }

  // Saved clones must survive GC after callbacks returned.
  rt.evaluateJavaScript(std::make_shared<StringBuffer>("gc();"), "gc.js");
  ASSERT_FALSE(savedValues.empty());
  EXPECT_TRUE(savedValues[0].isObject());
  EXPECT_EQ(savedValues[0].getObject(rt).getProperty(rt, "tag").getNumber(), 1);
  EXPECT_EQ(savedValues[1].getObject(rt).getProperty(rt, "k").getNumber(), 0);
}

TEST(LegacyHotpath, DeepNestedCallsAndConstructorExceptions) {
  v8runtime::V8RuntimeArgs args;
  auto runtime = v8runtime::makeV8Runtime(std::move(args));
  Runtime &rt = *runtime;

  Function stepJs = rt.evaluateJavaScript(
                          std::make_shared<StringBuffer>(
                              "(function step(n) { return n <= 0 ? 0 : 1 + bounce(n - 1); })"),
                          "deep.js")
                        .getObject(rt)
                        .getFunction(rt);
  Function bounce = Function::createFromHostFunction(
      rt,
      PropNameID::forAscii(rt, "bounce"),
      1,
      [&](Runtime &r, const Value &, const Value *argv, size_t count) -> Value {
        if (count == 0) return Value(0);
        return stepJs.call(r, argv[0]);
      });
  rt.global().setProperty(rt, "bounce", std::move(bounce));

  // Exceeds old uint8_t callCookie wraparound at 256 on 64-bit Release; stay
  // within V8's stack limit for unoptimized Debug frames and 32-bit IA32
  // (V8_DEFAULT_STACK_SIZE_KB = 472 KB vs 984 KB on 64-bit).
#if defined(_DEBUG) || defined(_M_IX86)
  constexpr int kNestedDepth = 64;
#else
  constexpr int kNestedDepth = 280;
#endif
  EXPECT_EQ(stepJs.call(rt, Value(kNestedDepth)).getNumber(), kNestedDepth);
  // Stack overflow across JS <-> HostFunction must throw JSError cleanly without aborting.
  EXPECT_THROW(stepJs.call(rt, Value(2000)), JSError);
  // Runtime remains healthy after stack overflow recovery.
  EXPECT_EQ(stepJs.call(rt, Value(8)).getNumber(), 8);

  Function throwingCtor = rt.evaluateJavaScript(
                                std::make_shared<StringBuffer>("(function BadCtor() { throw new Error('boom'); })"),
                                "ctor.js")
                              .getObject(rt)
                              .getFunction(rt);
  for (int i = 0; i < 10; ++i) {
    EXPECT_THROW(throwingCtor.callAsConstructor(rt), JSError);
  }
  Function arrowNotCtor = rt.evaluateJavaScript(std::make_shared<StringBuffer>("(() => 1)"), "arrow.js")
                              .getObject(rt)
                              .getFunction(rt);
  EXPECT_THROW(arrowNotCtor.callAsConstructor(rt), JSError);

  // Clobbering globalThis.Error must not crash ReportException with non-Object JSError::value().
  rt.evaluateJavaScript(std::make_shared<StringBuffer>("globalThis.Error = null;"), "clobber-error.js");
  EXPECT_THROW(rt.evaluateJavaScript(std::make_shared<StringBuffer>("throw 'raw';"), "raw-throw.js"), JSError);
}

TEST(LegacyHotpath, HostObjectO1CheckIndexedNamedSymbolAndThrowingGetters) {
  v8runtime::V8RuntimeArgs args;
  auto runtime = v8runtime::makeV8Runtime(std::move(args));
  Runtime &rt = *runtime;

  class TestHostObj final : public HostObject {
   public:
    std::vector<PropNameID> seenNames;
    Value get(Runtime &r, const PropNameID &name) override {
      seenNames.emplace_back(r, name); // exercises clonePropNameID on both String and Symbol
      std::string key = name.utf8(r);
      if (key == "throwErr") {
        throw std::runtime_error("host get error");
      }
      if (key == "42") {
        return Value(420);
      }
      return String::createFromUtf8(r, "v:" + key);
    }
    void set(Runtime &r, const PropNameID &name, const Value &val) override {
      seenNames.emplace_back(r, name);
      if (name.utf8(r) == "badSet") {
        throw JSError(r, "host set error");
      }
      lastSet_ = val.isNumber() ? val.getNumber() : -1;
    }
    std::vector<PropNameID> getPropertyNames(Runtime &r) override {
      std::vector<PropNameID> out;
      out.push_back(PropNameID::forAscii(r, "alpha"));
      out.push_back(PropNameID::forAscii(r, "42"));
      return out;
    }
    double lastSet_{0};
  };

  auto hostObjImpl = std::make_shared<TestHostObj>();
  Object hostObj = Object::createFromHostObject(rt, hostObjImpl);
  rt.global().setProperty(rt, "ho", hostObj);

  EXPECT_TRUE(hostObj.isHostObject(rt));
  EXPECT_EQ(rt.evaluateJavaScript(std::make_shared<StringBuffer>("ho.alpha"), "ho1.js").getString(rt).utf8(rt),
            "v:alpha");
  EXPECT_EQ(rt.evaluateJavaScript(std::make_shared<StringBuffer>("ho[42]"), "ho2.js").getNumber(), 420);
  rt.evaluateJavaScript(std::make_shared<StringBuffer>("ho[7] = 99;"), "ho3.js");
  EXPECT_EQ(hostObjImpl->lastSet_, 99);

  // Symbol property access & clonePropNameID on Symbol PropNameID
  Symbol unnamedSym = rt.evaluateJavaScript(std::make_shared<StringBuffer>("Symbol()"), "sym0.js").getSymbol(rt);
  EXPECT_EQ(unnamedSym.toString(rt), "Symbol()");
  Symbol namedSym = rt.evaluateJavaScript(std::make_shared<StringBuffer>("Symbol('skey')"), "sym1.js").getSymbol(rt);
  PropNameID symProp = PropNameID::forSymbol(rt, namedSym);
  PropNameID symPropClone(rt, symProp);
  EXPECT_TRUE(PropNameID::compare(rt, symProp, symPropClone));
  EXPECT_EQ(hostObj.getProperty(rt, symPropClone).getString(rt).utf8(rt), "v:skey");

  // Throwing getter on plain JS object / array throws JSError instead of aborting.
  Object getterObj = rt.evaluateJavaScript(
                           std::make_shared<StringBuffer>(
                               "({ get fail() { throw new Error('getter boom'); } })"),
                           "getter.js")
                         .getObject(rt);
  EXPECT_THROW(getterObj.getProperty(rt, "fail"), JSError);
  EXPECT_THROW(getterObj.getProperty(rt, PropNameID::forAscii(rt, "fail")), JSError);

  // O(1) isHostObject with many host objects + null prototype + non-host objects
  std::vector<Object> many;
  for (int i = 0; i < 256; ++i) {
    many.push_back(Object::createFromHostObject(rt, hostObjImpl));
  }
  for (const auto &o : many) {
    EXPECT_TRUE(o.isHostObject(rt));
  }
  rt.evaluateJavaScript(std::make_shared<StringBuffer>("Object.setPrototypeOf(ho, null);"), "nullproto.js");
  EXPECT_TRUE(hostObj.isHostObject(rt));
  EXPECT_FALSE(Object(rt).isHostObject(rt));
  Object child = rt.evaluateJavaScript(std::make_shared<StringBuffer>("Object.create(ho)"), "child.js").getObject(rt);
  EXPECT_FALSE(child.isHostObject(rt));
}

TEST(LegacyHotpath, MultiRuntimeSameThreadCrossContextAndLoopBound) {
  auto rt1 = v8runtime::makeV8Runtime(v8runtime::V8RuntimeArgs{});
  auto rt2 = v8runtime::makeV8Runtime(v8runtime::V8RuntimeArgs{});

  rt1->global().setProperty(*rt1, "id", 1);
  rt2->global().setProperty(*rt2, "id", 2);

  Function readBoth = Function::createFromHostFunction(
      *rt1,
      PropNameID::forAscii(*rt1, "readBoth"),
      0,
      [&](Runtime &r1, const Value &, const Value *, size_t) -> Value {
        double a = r1.global().getProperty(r1, "id").getNumber();
        double b = rt2->global().getProperty(*rt2, "id").getNumber();
        // Tight loop inside HostFunction verifies HandleScope does not accumulate unbounded Locals.
        PropNameID key = PropNameID::forAscii(r1, "id");
        double sum = 0;
        for (int i = 0; i < 20000; ++i) {
          sum += r1.global().getProperty(r1, key).getNumber();
        }
        return Value(a * 10 + b + (sum == 20000 ? 100 : 0));
      });
  rt1->global().setProperty(*rt1, "readBoth", std::move(readBoth));

  EXPECT_EQ(rt1->evaluateJavaScript(std::make_shared<StringBuffer>("readBoth()"), "cross.js").getNumber(), 112);
  EXPECT_EQ(rt2->global().getProperty(*rt2, "id").getNumber(), 2);
}

int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
