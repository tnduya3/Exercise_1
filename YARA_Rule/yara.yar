rule Detect_AntiDebug_AntiVM_Lab {
    meta:
        description = "Phát hiện các đặc trưng mã nhị phân của kỹ thuật Anti-Debug và Anti-VM"
        author = "G05 NT230.Q21.ANTT"
        date = "2026-05-20"

    strings:
        /* --- 1. ANTI-DEBUG ARTIFACTS --- */
        $api_IsDebuggerPresent = "IsDebuggerPresent" ascii wide nocase
        
        // PEB Checks
        $asm_peb_32 = { 64 A1 30 00 00 00 } 
        $asm_peb_64 = { 65 48 8B 04 25 60 00 00 00 }
        $src_peb_32_func = "__readfsdword" ascii wide
        $src_peb_64_func = "__readgsqword" ascii wide

        // Check RDTSC Time Attack
        $asm_rdtsc = { 0F 31 }
        $src_rdtsc_func = "__rdtsc" ascii wide

        /* --- 2. ANTI-VM ARTIFACTS --- */
        // CPUID instruction
        $asm_cpuid = { 0F A2 }
        $src_cpuid_func = "__cpuid" ascii wide

        // Check file hệ thống của VMware
        $sys_1 = "vmhgfs.sys" ascii wide nocase
        $sys_2 = "vmmemctl.sys" ascii wide nocase
        $sys_3 = "vmmouse.sys" ascii wide nocase
        $sys_4 = "vmrawdsk.sys" ascii wide nocase

        // Check tên Service của VMware
        $svc_1 = "VMTools" ascii wide nocase
        $svc_2 = "vmvss" ascii wide nocase
        $svc_3 = "VGAuthService" ascii wide nocase
        $svc_4 = "VMware Physical Disk Helper Service" ascii wide nocase

        // Check MAC Address (GetAdaptersInfo & OUI 00:0C:29)
        $mac_api = "GetAdaptersInfo" ascii wide nocase
        $mac_oui_bytes = { 00 0C 29 }

    condition:
        // Đòi hỏi phải có cả dấu hiệu Anti-Debug và Anti-VM
        (
            $api_IsDebuggerPresent or 
            $asm_peb_32 or 
            $asm_peb_64 or 
            $src_peb_32_func or 
            $src_peb_64_func or 
            $asm_rdtsc or 
            $src_rdtsc_func
        ) and (
            $asm_cpuid or 
            $src_cpuid_func or
            any of ($sys_*) or 
            any of ($svc_*) or 
            ($mac_api and $mac_oui_bytes)
        )
}