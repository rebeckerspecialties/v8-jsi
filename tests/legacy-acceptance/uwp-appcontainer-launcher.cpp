// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Desktop launcher that spawns uwp-appcontainer-worker.exe inside two real
// Windows AppContainer sandboxes:
//   1. With the 'codeGeneration' capability (verifies full V8 JIT via *FromApp).
//   2. Without 'codeGeneration' (verifies automatic --jitless fallback).

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <userenv.h>

#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "userenv.lib")

namespace {

using DeriveCapabilitySidsFromNameFn = BOOL(WINAPI *)(
    LPCWSTR CapName,
    PSID **CapabilityGroupSids,
    DWORD *CapabilityGroupSidCount,
    PSID **CapabilitySids,
    DWORD *CapabilitySidCount);

bool grantDirectoryAccess(const std::wstring &dirPath, PSID sid) {
  PACL oldDacl = nullptr;
  PSECURITY_DESCRIPTOR sd = nullptr;
  if (GetNamedSecurityInfoW(
          dirPath.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
          nullptr, nullptr, &oldDacl, nullptr, &sd) != ERROR_SUCCESS) {
    return false;
  }

  EXPLICIT_ACCESSW ea{};
  ea.grfAccessPermissions = GENERIC_READ | GENERIC_EXECUTE;
  ea.grfAccessMode = GRANT_ACCESS;
  ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
  ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
  ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
  ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(sid);

  PACL newDacl = nullptr;
  DWORD rc = SetEntriesInAclW(1, &ea, oldDacl, &newDacl);
  if (rc == ERROR_SUCCESS) {
    rc = SetNamedSecurityInfoW(
        const_cast<LPWSTR>(dirPath.c_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        nullptr, nullptr, newDacl, nullptr);
    LocalFree(newDacl);
  }
  LocalFree(sd);
  return rc == ERROR_SUCCESS;
}

int runInAppContainer(
    PSID packageSid,
    const std::wstring &workerExe,
    const std::wstring &workDir,
    bool withCodeGeneration) {
  std::vector<SID_AND_ATTRIBUTES> capabilities;
  PSID *capGroupSids = nullptr;
  DWORD capGroupCount = 0;
  PSID *capSids = nullptr;
  DWORD capCount = 0;

  if (withCodeGeneration) {
    HMODULE kernelbase = GetModuleHandleW(L"kernelbase.dll");
    auto deriveFn = kernelbase
        ? reinterpret_cast<DeriveCapabilitySidsFromNameFn>(
              GetProcAddress(kernelbase, "DeriveCapabilitySidsFromName"))
        : nullptr;
    if (!deriveFn) {
      std::fprintf(stderr, "Failed to resolve DeriveCapabilitySidsFromName\n");
      return 1;
    }
    if (!deriveFn(L"codeGeneration", &capGroupSids, &capGroupCount, &capSids, &capCount) ||
        capCount == 0) {
      std::fprintf(stderr, "DeriveCapabilitySidsFromName(codeGeneration) failed: %lu\n", GetLastError());
      return 1;
    }
    for (DWORD i = 0; i < capCount; ++i) {
      SID_AND_ATTRIBUTES attr{};
      attr.Sid = capSids[i];
      attr.Attributes = SE_GROUP_ENABLED;
      capabilities.push_back(attr);
    }
  }

  SECURITY_CAPABILITIES secCaps{};
  secCaps.AppContainerSid = packageSid;
  secCaps.Capabilities = capabilities.empty() ? nullptr : capabilities.data();
  secCaps.CapabilityCount = static_cast<DWORD>(capabilities.size());

  SIZE_T attrSize = 0;
  InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
  std::vector<BYTE> attrBuf(attrSize);
  auto *attrList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
  if (!InitializeProcThreadAttributeList(attrList, 1, 0, &attrSize) ||
      !UpdateProcThreadAttribute(
          attrList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
          &secCaps, sizeof(secCaps), nullptr, nullptr)) {
    std::fprintf(stderr, "Failed to initialize AppContainer attributes: %lu\n", GetLastError());
    return 1;
  }

  std::wstring cmdLine = L"\"" + workerExe + L"\" " +
      (withCodeGeneration ? L"--expect-codegen=1" : L"--expect-codegen=0");

  STARTUPINFOEXW si{};
  si.StartupInfo.cb = sizeof(si);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  si.StartupInfo.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
  si.StartupInfo.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
  si.StartupInfo.hStdError = GetStdHandle(STD_ERROR_HANDLE);
  si.lpAttributeList = attrList;

  PROCESS_INFORMATION pi{};
  std::printf("=== Launching AppContainer worker (%s) ===\n",
              withCodeGeneration ? "WITH codeGeneration / JIT" : "WITHOUT codeGeneration / auto --jitless");
  std::fflush(stdout);

  BOOL created = CreateProcessW(
      workerExe.c_str(),
      cmdLine.data(),
      nullptr,
      nullptr,
      TRUE,
      EXTENDED_STARTUPINFO_PRESENT,
      nullptr,
      workDir.c_str(),
      &si.StartupInfo,
      &pi);

  DeleteProcThreadAttributeList(attrList);
  for (DWORD i = 0; i < capGroupCount; ++i) LocalFree(capGroupSids[i]);
  LocalFree(capGroupSids);
  for (DWORD i = 0; i < capCount; ++i) LocalFree(capSids[i]);
  LocalFree(capSids);

  if (!created) {
    std::fprintf(stderr, "CreateProcessW in AppContainer failed: %lu\n", GetLastError());
    return 1;
  }

  DWORD wait = WaitForSingleObject(pi.hProcess, 120000);
  DWORD exitCode = 1;
  if (wait != WAIT_OBJECT_0) {
    std::fprintf(stderr, "AppContainer worker timed out (wait=%lu)\n", wait);
    TerminateProcess(pi.hProcess, 1);
  } else {
    GetExitCodeProcess(pi.hProcess, &exitCode);
  }
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  if (exitCode != 0) {
    std::fprintf(stderr, "AppContainer worker exited with code %lu (0x%08lx)\n", exitCode, exitCode);
    return 1;
  }
  return 0;
}

} // namespace

int wmain(int argc, wchar_t **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "Usage: uwp-appcontainer-launcher.exe <path-to-worker.exe>\n");
    return 2;
  }

  const std::wstring workerExe = argv[1];
  const size_t slash = workerExe.find_last_of(L"\\/");
  const std::wstring workDir = slash == std::wstring::npos ? L"." : workerExe.substr(0, slash);

  const std::wstring profileName = L"V8Jsi.UwpSmoke." + std::to_wstring(GetCurrentProcessId());
  DeleteAppContainerProfile(profileName.c_str());

  PSID packageSid = nullptr;
  HRESULT hr = CreateAppContainerProfile(
      profileName.c_str(), L"V8Jsi UWP Smoke", L"V8Jsi UWP AppContainer verification",
      nullptr, 0, &packageSid);
  if (FAILED(hr) || !packageSid) {
    std::fprintf(stderr, "CreateAppContainerProfile failed: 0x%08lx\n", static_cast<unsigned long>(hr));
    return 1;
  }

  PSID allAppPackagesSid = nullptr;
  if (ConvertStringSidToSidW(L"S-1-15-2-1", &allAppPackagesSid)) {
    grantDirectoryAccess(workDir, allAppPackagesSid);
    LocalFree(allAppPackagesSid);
  }
  grantDirectoryAccess(workDir, packageSid);

  int rc = runInAppContainer(packageSid, workerExe, workDir, true);
  if (rc == 0) {
    rc = runInAppContainer(packageSid, workerExe, workDir, false);
  }

  FreeSid(packageSid);
  DeleteAppContainerProfile(profileName.c_str());
  return rc;
}
