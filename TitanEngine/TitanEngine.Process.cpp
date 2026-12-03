#include "stdafx.h"
#include "definitions.h"
#include "Global.Handle.h"
#include "Global.Engine.h"
#include "Global.Debugger.h"
#include <TlHelp32.h>

// TitanEngine.Process.functions:
__declspec(dllexport) long TITCALL GetActiveProcessId(char* szImageName)
{
    wchar_t uniImageName[MAX_PATH] = {0};

    if(szImageName != NULL)
    {
        MultiByteToWideChar(CP_ACP, NULL, szImageName, -1, uniImageName, _countof(uniImageName));
        return(GetActiveProcessIdW(uniImageName));
    }
    else
    {
        return(NULL);
    }
}

__declspec(dllexport) long TITCALL GetActiveProcessIdW(wchar_t* szImageName)
{

    int i;
    wchar_t* szTranslatedProcName;
    DWORD bProcessId[1024] = {};
    wchar_t szProcessPath[1024] = {};
    DWORD cbNeeded = NULL;
    HANDLE hProcess;
    wchar_t* nameOnly = 0;

    if(EnumProcesses(bProcessId, sizeof(bProcessId), &cbNeeded))
    {
        for(i = 0; i < (int)(cbNeeded / sizeof(DWORD)); i++)
        {
            if(bProcessId[i] != NULL)
            {
                hProcess = EngineOpenProcess(PROCESS_QUERY_INFORMATION, false, bProcessId[i]);
                if(hProcess != NULL)
                {
                    if(GetProcessImageFileNameW(hProcess, szProcessPath, _countof(szProcessPath)) > NULL)
                    {
                        szTranslatedProcName = (wchar_t*)TranslateNativeNameW(szProcessPath);
                        lstrcpyW(szProcessPath, szTranslatedProcName);
                        VirtualFree((void*)szTranslatedProcName, NULL, MEM_RELEASE);
                        EngineCloseHandle(hProcess);

                        if(_wcsicmp(szProcessPath, szImageName) == 0)
                        {
                            return(bProcessId[i]);
                        }
                        else
                        {
                            nameOnly = wcsrchr(szProcessPath, L'\\');
                            if(nameOnly)
                            {
                                nameOnly++;
                                if(_wcsicmp(nameOnly, szImageName) == 0)
                                {
                                    return(bProcessId[i]);
                                }
                            }
                        }
                    }
                    else
                    {
                        EngineCloseHandle(hProcess);
                    }
                }
            }
        }
    }
    return(NULL);
}

__declspec(dllexport) void TITCALL EnumProcessesWithLibrary(char* szLibraryName, void* EnumFunction)
{

    int i;
    int j;
    typedef void(TITCALL * fEnumFunction)(DWORD ProcessId, HMODULE ModuleBaseAddress);
    fEnumFunction myEnumFunction = (fEnumFunction)EnumFunction;
    HMODULE EnumeratedModules[1024] = {0};
    DWORD bProcessId[1024] = {0};
    char szModuleName[1024] = {0};
    DWORD pProcessIdCount = NULL;
    DWORD cbNeeded = 0;
    HANDLE hProcess;

    if(EnumFunction != NULL)
    {
        if(EnumProcesses(bProcessId, sizeof(bProcessId), &pProcessIdCount))
        {
            for(i = 0; i < (int)(pProcessIdCount / sizeof(DWORD)); i++)
            {
                if(bProcessId[i] != NULL)
                {
                    hProcess = EngineOpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, bProcessId[i]);
                    if(hProcess != NULL)
                    {
                        RtlZeroMemory(EnumeratedModules, sizeof(EnumeratedModules));
                        if(EnumProcessModules(hProcess, (HMODULE*)EnumeratedModules, sizeof(EnumeratedModules), &cbNeeded))
                        {
                            for(j = 0; j < (int)(cbNeeded / sizeof(HMODULE)); j++)
                            {
                                if(EnumeratedModules[j] != NULL)
                                {
                                    if(GetModuleBaseNameA(hProcess, EnumeratedModules[j], szModuleName, _countof(szModuleName)) > NULL)
                                    {
                                        if(lstrcmpiA(szModuleName, szLibraryName) == NULL)
                                        {
                                            __try
                                            {
                                                myEnumFunction(bProcessId[i], EnumeratedModules[j]);
                                            }
                                            __except(EXCEPTION_EXECUTE_HANDLER)
                                            {
                                                EngineCloseHandle(hProcess);
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        EngineCloseHandle(hProcess);
                    }
                }
            }
        }
    }
}

__declspec(dllexport) HANDLE TITCALL TitanOpenProcess(DWORD dwDesiredAccess, bool bInheritHandle, DWORD dwProcessId)
{
    return EngineOpenProcess(dwDesiredAccess, bInheritHandle, dwProcessId);
}

__declspec(dllexport) HANDLE TITCALL TitanOpenThread(DWORD dwDesiredAccess, bool bInheritHandle, DWORD dwThreadId)
{
    return EngineOpenThread(dwDesiredAccess, bInheritHandle, dwThreadId);
}

__declspec(dllexport) bool TITCALL TitanGetProcessImagePathW(HANDLE hProcess, LPWSTR szPath, SIZE_T cchPath)
{
    if(!hProcess || !szPath || !cchPath || cchPath > MAXDWORD)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    DWORD length = (DWORD)cchPath;
    return !!QueryFullProcessImageNameW(hProcess, 0, szPath, &length);
}

__declspec(dllexport) bool TITCALL TitanGetModulePathW(HANDLE hProcess, ULONG_PTR ModuleBase, LPWSTR szPath, SIZE_T cchPath)
{
    if(!hProcess || !ModuleBase || !szPath || !cchPath || cchPath > MAXDWORD)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    return GetModuleFileNameExW(hProcess, (HMODULE)ModuleBase, szPath, (DWORD)cchPath) != 0;
}

__declspec(dllexport) bool TITCALL TitanCloseHandle(HANDLE hEngineHandle)
{
    return EngineCloseHandle(hEngineHandle);
}

__declspec(dllexport) bool TITCALL ProcessIsWow64(HANDLE hProcess, PBOOL isWow64)
{
    return !!IsWow64Process(hProcess, isWow64);
}

__declspec(dllexport) bool TITCALL TitanTerminateProcess(HANDLE hProcess, DWORD exitCode)
{
    return !!TerminateProcess(hProcess, exitCode);
}

static ULONG_PTR pauseBreakInStartAddress()
{
    auto localNtdll = GetModuleHandleW(L"ntdll.dll");
    auto localStart = localNtdll ? GetProcAddress(localNtdll, "DbgUiRemoteBreakin") : nullptr;
    if(!localStart || !dbgProcessInformation.dwProcessId)
        return 0;

    auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                             dbgProcessInformation.dwProcessId);
    if(snapshot == INVALID_HANDLE_VALUE)
        return 0;
    MODULEENTRY32W module = {};
    module.dwSize = sizeof(module);
    ULONG_PTR result = 0;
    if(Module32FirstW(snapshot, &module))
    {
        do
        {
            if(!_wcsicmp(module.szModule, L"ntdll.dll"))
            {
                result = (ULONG_PTR)module.modBaseAddr +
                         (ULONG_PTR)localStart - (ULONG_PTR)localNtdll;
                break;
            }
        }
        while(Module32NextW(snapshot, &module));
    }
    CloseHandle(snapshot);
    return result;
}

static bool requestPauseBreakIn()
{
    auto startAddress = pauseBreakInStartAddress();
    if(!startAddress)
    {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return false;
    }
    EngineExpectPauseBreakIn(startAddress);
    if(DebugBreakProcess(dbgProcessInformation.hProcess))
        return true;
    EngineCancelPauseBreakIn();
    return false;
}

__declspec(dllexport) bool TITCALL RequestPause(TitanPausePolicy MaximumPolicy, TITANCBPAUSE PauseCallback)
{
    if(MaximumPolicy < UE_PAUSE_POLICY_NONINVASIVE || MaximumPolicy > UE_PAUSE_POLICY_AGGRESSIVE ||
       !PauseCallback || !engineFileIsBeingDebugged || !dbgProcessInformation.hProcess)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }

    ULONGLONG pauseGeneration = 0;
    if(!EngineBeginPause((LPVOID)PauseCallback, pauseGeneration))
    {
        if(EnginePauseShouldEscalate(MaximumPolicy))
            requestPauseBreakIn(); // The original, less intrusive request remains pending on failure.
        return true;
    }

    if(MaximumPolicy == UE_PAUSE_POLICY_NONINVASIVE)
    {
        EngineCancelPause();
        SetLastError(ERROR_NOT_SUPPORTED);
        return false;
    }

    auto threadId = DebugAttachedToProcess || !DBGEvent.dwThreadId
                    ? dbgProcessInformation.dwThreadId
                    : DBGEvent.dwThreadId;
    auto thread = EngineOpenThread(THREAD_GETSETSUSPEND, false, threadId);
    if(!thread)
    {
        if(MaximumPolicy == UE_PAUSE_POLICY_AGGRESSIVE && requestPauseBreakIn())
            return true;
        EngineCancelPause();
        return false;
    }

    auto previousSuspendCount = SuspendThread(thread);
    if(previousSuspendCount != 0)
    {
        if(previousSuspendCount != (DWORD)-1)
            ResumeThread(thread);
        EngineCloseHandle(thread);
        if(MaximumPolicy == UE_PAUSE_POLICY_AGGRESSIVE && requestPauseBreakIn())
            return true;
        EngineCancelPause();
        SetLastError(ERROR_BUSY);
        return false;
    }

    auto cip = GetContextDataEx(thread, UE_CIP);
    auto armed = cip && SetBPX(cip, UE_SINGLESHOOT, (LPVOID)&EngineCompletePauseFromBreakpoint);
    if(armed)
    {
        EngineRecordPauseBreakpoint(pauseGeneration, cip);
        PostThreadMessageW(threadId, WM_NULL, 0, 0);
    }
    auto resumed = ResumeThread(thread) != (DWORD)-1;
    EngineCloseHandle(thread);
    if(armed && resumed)
        return true;
    if(armed)
        EngineClearPauseBreakpoint(pauseGeneration, cip);

    if(MaximumPolicy == UE_PAUSE_POLICY_AGGRESSIVE && requestPauseBreakIn())
        return true;
    EngineCancelPause();
    return false;
}

__declspec(dllexport) void TITCALL CancelPause()
{
    EngineCancelPause(true, false);
}

__declspec(dllexport) HANDLE TITCALL TitanCreateRemoteThread(HANDLE hProcess, LPTHREAD_START_ROUTINE start, LPVOID argument, DWORD creationFlags, LPDWORD threadId)
{
    return CreateRemoteThread(hProcess, nullptr, 0, start, argument, creationFlags, threadId);
}

__declspec(dllexport) DWORD TITCALL TitanSuspendThread(HANDLE hThread)
{
    return SuspendThread(hThread);
}

__declspec(dllexport) DWORD TITCALL TitanResumeThread(HANDLE hThread)
{
    return ResumeThread(hThread);
}

__declspec(dllexport) bool TITCALL TitanTerminateThread(HANDLE hThread, DWORD exitCode)
{
    return !!TerminateThread(hThread, exitCode);
}

__declspec(dllexport) DWORD TITCALL TitanGetThreadId(HANDLE hThread)
{
    return GetThreadId(hThread);
}

__declspec(dllexport) int TITCALL TitanGetThreadPriority(HANDLE hThread)
{
    return GetThreadPriority(hThread);
}

__declspec(dllexport) bool TITCALL TitanSetThreadPriority(HANDLE hThread, int priority)
{
    return !!SetThreadPriority(hThread, priority);
}

__declspec(dllexport) bool TITCALL TitanGetThreadTimes(HANDLE hThread, LPFILETIME creation, LPFILETIME exit, LPFILETIME kernel, LPFILETIME user)
{
    return !!GetThreadTimes(hThread, creation, exit, kernel, user);
}

__declspec(dllexport) bool TITCALL TitanQueryThreadCycleTime(HANDLE hThread, PULONG64 cycleTime)
{
    return !!QueryThreadCycleTime(hThread, cycleTime);
}