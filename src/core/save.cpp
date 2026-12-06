#include<fstream>
#include"save.h"
#include<algorithm>
namespace save_result {
    bool save_report_to_file(const std::string & output_path, const RawFileData & raw_data, const AnalysisResult & result) {
        std::ofstream file(output_path);
        if (!file.is_open()) {
            return false; 
        }

        file << "==================================================\n";
        file << "          PE ANALYZER REPORT GENERATED            \n";
        file << "==================================================\n\n";
        file << "================ [ GENERAL INFO ] ================\n";
        file << "File Name:     " << raw_data.file_name << "\n";
        file << "Sections:      " << raw_data.section_count << "\n";
        file << "Digital Sign:  " << (raw_data.sig_info.has_signature ? (raw_data.sig_info.is_valid ? "VALID" : "INVALID / BROKEN") : "NOT SIGNED") << "\n";
        file << "\n================= [ SECTIONS ] ==================\n";
        size_t display_sections = std::min(raw_data.section_names.size(), raw_data.sections_entropy.size());
        for (size_t i = 0; i < display_sections; ++i) {
            file << "-> Section: " << raw_data.section_names[i]
                << " | Size: " << raw_data.section_raw_size[i]
                << " | Entropy: " << raw_data.sections_entropy[i].comparison.entropy_all << "\n";

            for (const auto& sig : raw_data.sections_entropy[i].found_signatures) {
                if (sig.found) {
                    file << "   [!] Signature Match: Type ID " << static_cast<int>(sig.type)
                        << " at offset 0x" << std::hex << sig.offset << std::dec << "\n";
                }
            }
        }
        file << "\n================= [ IMPORTS ] ===================\n";
        file << "[*] Imported DLLs:\n";
        for (const auto& dll : raw_data.imported_dlls) {
            file << "    - " << dll << "\n";
        }

        file << "\n[*] Suspect/Tracked Functions:\n";
        for (const auto& func : raw_data.imported_functions) {
            file << "    + " << func << "\n";
        }
        file << "\n=============== [ ASSEMBLY SCAN ] ===============\n";
        file << "Anti-Debug Tricks: " << (result.ASM_SCAN.anti_debug ? "DETECTED !!" : "None") << "\n";
        file << "ROP Chain Traps:   " << (result.ASM_SCAN.rop_find ? "DETECTED !!" : "None") << "\n";
        file << "ROP Gadgets Found: " << result.ASM_SCAN.rop_count << " units\n";

        if (!result.ASM_SCAN.asm_alert.empty()) {
            file << "[*] Assembly Engine Warnings:\n";
            for (const auto& asm_warn : result.ASM_SCAN.asm_alert) {
                file << "    [!] " << asm_warn << "\n";
            }
        }
        file << "\n================ [ SCAN ALERTS ] ================\n";
        if (result.alerts.empty()) {
            file << "[+] Statical heuristics cleanly passed. No alerts.\n";
        }
        else {
            for (const auto& alert : result.alerts) {
                file << "[-] ALERT: " << alert << "\n";
            }
        }

        if (!result.chains.empty()) {
            file << "\n[*] Triggered Behavioral Chains:\n";
            for (const auto& chain : result.chains) {
                file << "    [X] " << chain << "\n";
            }
        }

        file << "\n==================================================\n";
        file << " FINAL RISK SCORE: [ " << result.risk_score << " / 100 ]\n";
        file << "==================================================\n";

        file.close(); // Закрываем файл
        return true;
   }
}