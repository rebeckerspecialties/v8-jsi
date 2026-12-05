// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// AppContainer worker compiled with WINAPI_FAMILY=WINAPI_FAMILY_APP,
// /APPCONTAINER, dynamic Store CRT, and WindowsApp.lib against the staged
// ReactNative.V8Jsi.Windows.UWP package.

#define NAPI_EXPERIMENTAL
#include <V8JsiRuntime.h>
#include <node-api/js_runtime_api.h>

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

using namespace facebook;

static_assert(JSI_VERSION == 20);

namespace {

void require(bool condition, const char *message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

void ok(napi_status status, const char *message) {
  if (status != napi_ok) {
    throw std::runtime_error(message);
  }
}

jsi::Value eval(jsi::Runtime &rt, const char *source) {
  return rt.evaluateJavaScript(
      std::make_shared<jsi::StringBuffer>(source), "uwp-smoke.js");
}

bool probeCodeGenerationCapability() {
  SYSTEM_INFO si{};
  GetNativeSystemInfo(&si);
  const SIZE_T pageSize = si.dwPageSize ? si.dwPageSize : 4096;
  void *mem = VirtualAllocFromApp(nullptr, pageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (!mem) {
    return false;
  }
  ULONG oldProtect = 0;
  const BOOL canExec = VirtualProtectFromApp(mem, pageSize, PAGE_EXECUTE_READWRITE, &oldProtect);
  VirtualFree(mem, 0, MEM_RELEASE);
  return canExec != FALSE;
}

struct SmokeHostObject final : jsi::HostObject {
  int64_t counter{41};

  jsi::Value get(jsi::Runtime &rt, const jsi::PropNameID &name) override {
    if (name.utf8(rt) == "big") {
      return jsi::BigInt::fromInt64(rt, counter);
    }
    return jsi::Value::undefined();
  }

  void set(jsi::Runtime &rt, const jsi::PropNameID &name, const jsi::Value &value) override {
    if (name.utf8(rt) == "big" && value.isBigInt()) {
      counter = value.getBigInt(rt).getInt64(rt);
    }
  }

  std::vector<jsi::PropNameID> getPropertyNames(jsi::Runtime &rt) override {
    std::vector<jsi::PropNameID> names;
    names.push_back(jsi::PropNameID::forAscii(rt, "big"));
    return names;
  }
};

void testJsiBigIntAndHotpath() {
  v8runtime::V8RuntimeArgs args;
  auto rt = v8runtime::makeV8Runtime(std::move(args));
  require(rt != nullptr, "makeV8Runtime returned null");

  // 1. JSI 20 BigInt (64-bit signed, unsigned, and >64-bit multi-word).
  jsi::BigInt signedVal = jsi::BigInt::fromInt64(*rt, -9007199254740993LL);
  require(signedVal.isInt64(*rt), "signed BigInt should fit int64");
  require(signedVal.getInt64(*rt) == -9007199254740993LL, "signed BigInt roundtrip mismatch");
  require(signedVal.toString(*rt, 10).utf8(*rt) == "-9007199254740993", "signed BigInt decimal mismatch");

  jsi::BigInt unsignedVal = jsi::BigInt::fromUint64(*rt, 18446744073709551615ULL);
  require(unsignedVal.isUint64(*rt), "unsigned BigInt should fit uint64");
  require(unsignedVal.getUint64(*rt) == 18446744073709551615ULL, "unsigned BigInt roundtrip mismatch");
  require(unsignedVal.toString(*rt, 16).utf8(*rt) == "ffffffffffffffff", "unsigned BigInt hex mismatch");

  jsi::Value big128 = eval(*rt, "(1n << 100n) + 0x123456789abcdef0n");
  require(big128.isBigInt(), "128-bit expression did not return BigInt");
  require(!big128.getBigInt(*rt).isUint64(*rt), "128-bit BigInt should not fit uint64");
  require(
      big128.getBigInt(*rt).toString(*rt, 16).utf8(*rt) == "1000000000123456789abcdef0",
      "128-bit BigInt hex string mismatch");

  // 2. HostFunction (fast-path <=8 args and heap-path >8 args) + HostObject.
  auto sumFn = jsi::Function::createFromHostFunction(
      *rt, jsi::PropNameID::forAscii(*rt, "sum"), 1,
      [](jsi::Runtime &, const jsi::Value &, const jsi::Value *argv, size_t count) -> jsi::Value {
        double total = 0;
        for (size_t i = 0; i < count; ++i) {
          total += argv[i].getNumber();
        }
        return jsi::Value(total);
      });
  rt->global().setProperty(*rt, "sum", std::move(sumFn));
  require(eval(*rt, "sum(1, 2, 3, 4)").getNumber() == 10.0, "HostFunction 4-arg call failed");
  require(eval(*rt, "sum(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)").getNumber() == 78.0,
          "HostFunction 12-arg call failed");

  auto hostObj = std::make_shared<SmokeHostObject>();
  rt->global().setProperty(*rt, "host", jsi::Object::createFromHostObject(*rt, hostObj));
  require(rt->global().getPropertyAsObject(*rt, "host").isHostObject(*rt), "isHostObject returned false");
  require(eval(*rt, "host.big === 41n").getBool(), "HostObject BigInt getter failed");
  eval(*rt, "host.big = 9007199254740995n;");
  require(hostObj->counter == 9007199254740995LL, "HostObject BigInt setter failed");

  // 3. Hot loop + exception propagation.
  require(eval(*rt, "(() => { let s = 0; for (let i = 0; i < 5000; ++i) s += sum(i, 1); return s; })()").getNumber() ==
              12502500.0,
          "hot loop sum mismatch");
  bool caught = false;
  try {
    eval(*rt, "throw new RangeError('uwp-error')");
  } catch (const jsi::JSError &err) {
    caught = err.getMessage().find("uwp-error") != std::string::npos;
  }
  require(caught, "JSError propagation failed");
}

void testNodeApiV7BigInt() {
  jsr_config config{};
  jsr_runtime runtime{};
  napi_env env{};
  ok(jsr_create_config(&config), "jsr_create_config failed");
  ok(jsr_create_runtime(config, &runtime), "jsr_create_runtime failed");
  ok(jsr_delete_config(config), "jsr_delete_config failed");
  ok(jsr_runtime_get_node_api_env(runtime, &env), "jsr_runtime_get_node_api_env failed");

  jsr_napi_env_scope scope{};
  ok(jsr_open_napi_env_scope(env, &scope), "jsr_open_napi_env_scope failed");

  napi_value bi64{};
  ok(napi_create_bigint_int64(env, -1234567890123456789LL, &bi64), "napi_create_bigint_int64 failed");
  int64_t out64 = 0;
  bool lossless = false;
  ok(napi_get_value_bigint_int64(env, bi64, &out64, &lossless), "napi_get_value_bigint_int64 failed");
  require(lossless && out64 == -1234567890123456789LL, "Node-API int64 BigInt mismatch");

  const uint64_t wordsIn[2] = {0xfedcba9876543210ULL, 0x0123456789abcdefULL};
  napi_value biWords{};
  ok(napi_create_bigint_words(env, 0, 2, wordsIn, &biWords), "napi_create_bigint_words failed");
  int signBit = -1;
  size_t wordCount = 2;
  uint64_t wordsOut[2] = {0, 0};
  ok(napi_get_value_bigint_words(env, biWords, &signBit, &wordCount, wordsOut),
     "napi_get_value_bigint_words failed");
  require(signBit == 0 && wordCount == 2 && wordsOut[0] == wordsIn[0] && wordsOut[1] == wordsIn[1],
          "Node-API multi-word BigInt mismatch");

  napi_value script{}, result{};
  ok(napi_create_string_utf8(env, "(1n << 65n) - 1n", NAPI_AUTO_LENGTH, &script),
     "napi_create_string_utf8 failed");
  ok(jsr_run_script(env, script, "uwp-napi.js", &result), "jsr_run_script BigInt failed");
  napi_valuetype type{};
  ok(napi_typeof(env, result, &type), "napi_typeof failed");
  require(type == napi_bigint, "jsr_run_script did not produce napi_bigint");

  ok(jsr_close_napi_env_scope(env, scope), "jsr_close_napi_env_scope failed");
  ok(jsr_delete_runtime(runtime), "jsr_delete_runtime failed");
}

} // namespace

int main(int argc, char **argv) {
  try {
    bool expectCodeGen = false;
    bool hasExpect = false;
    for (int i = 1; i < argc; ++i) {
      if (std::strcmp(argv[i], "--expect-codegen=1") == 0) {
        expectCodeGen = true;
        hasExpect = true;
      } else if (std::strcmp(argv[i], "--expect-codegen=0") == 0) {
        expectCodeGen = false;
        hasExpect = true;
      }
    }

    const bool canCodeGen = probeCodeGenerationCapability();
    std::printf("UWP AppContainer worker: codeGeneration=%d\n", canCodeGen ? 1 : 0);
    std::fflush(stdout);
    if (hasExpect) {
      require(canCodeGen == expectCodeGen,
              expectCodeGen ? "Expected codeGeneration capability in AppContainer, but VirtualProtectFromApp failed"
                            : "Expected no codeGeneration capability in AppContainer, but VirtualProtectFromApp succeeded");
    }

    testJsiBigIntAndHotpath();
    testNodeApiV7BigInt();

    std::printf("UWP AppContainer worker PASSED (codeGeneration=%d, JSI BigInt + Node-API v7 BigInt verified)\n",
                canCodeGen ? 1 : 0);
    std::fflush(stdout);
    return 0;
  } catch (const std::exception &ex) {
    std::fprintf(stderr, "UWP AppContainer worker FAILED: %s\n", ex.what());
    std::fflush(stderr);
    return 1;
  }
}
