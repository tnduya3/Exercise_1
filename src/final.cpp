#include <iostream>
#include <vector>
#include <string>
#include <windows.h>
#include <winsvc.h>
#include <iphlpapi.h>
#include <intrin.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")

// check Debugger
bool isDebuggerPresent()
{
    return IsDebuggerPresent() != 0;
}

bool isDebugged_RDTSC()
{
    unsigned __int64 t1 = __rdtsc();
    unsigned __int64 t2 = __rdtsc();

    if ((t2 - t1) > 0x100)
    {
        return true;
    }
    return false;
}

bool isDebugged_PEB()
{
    unsigned char isDebugged = 0;
#if defined(_WIN64) || defined(__x86_64__)
    DWORD64 peb = __readgsqword(0x60);
    isDebugged = *(unsigned char *)(peb + 2);
#elif defined(_WIN32) || defined(__i386__)
    DWORD peb = __readfsdword(0x30);
    isDebugged = *(unsigned char *)(peb + 2);
#endif
    return isDebugged != 0;
}

bool isDebugged()
{
    if (isDebuggerPresent() || isDebugged_RDTSC() || isDebugged_PEB())
    {
        return true;
    }
    return false;
}

// check for VMWare
bool checkVMwareFiles()
{
    std::vector<std::string> vmFiles = {
        "C:\\Windows\\System32\\drivers\\vmhgfs.sys",
        "C:\\Windows\\System32\\drivers\\vmmemctl.sys",
        "C:\\Windows\\System32\\drivers\\vmmouse.sys",
        "C:\\Windows\\System32\\drivers\\vmrawdsk.sys"};

    for (const auto &file : vmFiles)
    {
        if (GetFileAttributesA(file.c_str()) != INVALID_FILE_ATTRIBUTES)
        {
            return true;
        }
    }
    return false;
}

bool checkVMwareServices()
{
    std::vector<std::string> vmServices = {
        "VMTools",
        "vmvss",
        "VGAuthService",
        "VMware Physical Disk Helper Service"};

    SC_HANDLE hSCManager = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
    if (!hSCManager)
        return false;

    bool detected = false;
    for (const auto &service : vmServices)
    {
        SC_HANDLE hService = OpenServiceA(hSCManager, service.c_str(), SERVICE_QUERY_STATUS);
        if (hService)
        {
            detected = true;
            CloseServiceHandle(hService);
        }
    }
    CloseServiceHandle(hSCManager);
    return detected;
}

bool checkVMwareMAC()
{
    ULONG outBufLen = sizeof(IP_ADAPTER_INFO);
    PIP_ADAPTER_INFO pAdapterInfo = (IP_ADAPTER_INFO *)malloc(sizeof(IP_ADAPTER_INFO));

    if (GetAdaptersInfo(pAdapterInfo, &outBufLen) == ERROR_BUFFER_OVERFLOW)
    {
        free(pAdapterInfo);
        pAdapterInfo = (IP_ADAPTER_INFO *)malloc(outBufLen);
    }

    bool detected = false;
    if (GetAdaptersInfo(pAdapterInfo, &outBufLen) == NO_ERROR)
    {
        PIP_ADAPTER_INFO pAdapter = pAdapterInfo;
        while (pAdapter)
        {
            if (pAdapter->AddressLength == 6)
            {
                if (
                    (pAdapter->Address[0] == 0x00 && pAdapter->Address[1] == 0x0C && pAdapter->Address[2] == 0x29))
                {

                    detected = true;
                }
            }
            pAdapter = pAdapter->Next;
        }
    }
    if (pAdapterInfo)
        free(pAdapterInfo);
    return detected;
}

bool checkCPUID()
{
    int cpuInfo[4] = {0};
    __cpuid(cpuInfo, 1);

    bool hypervisorPresent = (cpuInfo[2] & (1 << 31)) != 0;

    if (hypervisorPresent)
    {
        __cpuid(cpuInfo, 0x40000000);
        char vendor[13];
        memcpy(vendor, &cpuInfo[1], 4);     // EBX
        memcpy(vendor + 4, &cpuInfo[2], 4); // ECX
        memcpy(vendor + 8, &cpuInfo[3], 4); // EDX
        vendor[12] = '\0';

        std::cout << "[+] Hypervisor Vendor: " << vendor << std::endl;
        return true;
    }
    return false;
}

bool checkRDTSC() {
    unsigned __int64 tsc1, tsc2;
    int cpuInfo[4];
    tsc1 = __rdtsc();
    __cpuid(cpuInfo, 0); 
    tsc2 = __rdtsc();

    unsigned __int64 delta = tsc2 - tsc1;
    if (delta > 1000) {
        return true;
    }
    return false;
}

bool isVM()
{
    if (checkVMwareFiles() || checkVMwareServices()|| checkVMwareMAC() || checkCPUID() || checkRDTSC())
    {
        return true;
    }
    return false;
}

bool isAnalysisEnvironment()
{
    return isDebugged() || isVM();
}

int main()
{
    if (isAnalysisEnvironment())
    {
        std::cout << "Analysis Environment Detected" << std::endl;
    }
    else
    {
        MessageBoxW(
            NULL,                                   
            L"23521047 - Nguyen Nhat Nguyen, \n 23520830 - Khieu Bao Lam, \n 23520727 - Phan Anh Khoi, \n 23520394 - Trinh Nhat Duy.",  
            L"G05 group",                        
            MB_OK | MB_ICONINFORMATION              
        );
    }
    return 0;
}