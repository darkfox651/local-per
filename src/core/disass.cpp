#include<iostream>
#include"disass.h"
#include<capstone/capstone.h>
#include <cwchar>
#include <cstring>
// лютый вайбкод заглушки чтобы собрать проект :))))))))))
// Старые заглушки
extern "C" void __cdecl my_wassert(const wchar_t*, const wchar_t*, unsigned) {}
extern "C" char* __cdecl my_strncat(char* dest, const char* src, size_t count) {
	return std::strncat(dest, src, count);
}

// ДОБАВЛЯЕМ НОВУЮ: Реализация strncpy
extern "C" char* __cdecl my_strncpy(char* dest, const char* src, size_t count) {
	return std::strncpy(dest, src, count);
}

// Превращаем в указатели для линковщика
extern "C" const auto __imp__wassert = &my_wassert;
extern "C" const auto __imp__strncat = &my_strncat;
extern "C" const auto __imp__strncpy = &my_strncpy; // ДОБАВЛЯЕМ СЮДА ПОРТ ДЛЯ
cap_disass sys_and_ollwm_check(const RawFileData& raw_data, AnalysisResult& asm_result,cs_insn* insn,cap_disass& scan,size_t count) {
   // auto& scan = asm_result.ASM_SCAN;
    if (raw_data.text_section_bytes.empty()) {
        return scan;
    }
    csh handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        return scan;
    }
    const auto& bytes = raw_data.text_section_bytes;
    int cmp_count = 0;
    int jcc_count = 0;
    int call_count = 0;
    bool ssn_load = false;
    bool r10_load = false;
    for (size_t i = 0; i < count; ++i) {
        if (insn[i].id == X86_INS_CALL) {
            call_count++;
        }
        else if (insn[i].mnemonic[0] == 'j' && insn[i].id != X86_INS_JMP) {
            jcc_count++;
        }
        if (insn[i].id == X86_INS_CMP && insn[i].detail != nullptr) {
            const auto& x86 = insn[i].detail->x86;
            if (x86.op_count == 2 && x86.operands[1].type == X86_OP_IMM) {
                int64_t imm = x86.operands[1].imm;
                if (imm > 0xFFFF || imm < -0xFFFF) {
                    cmp_count++;
                }
            }
        }
        if (insn[i].id == X86_INS_SYSCALL) {
            bool ssn_load = false;
            bool r10_load = false;
            for (size_t back = 1; back <= 4 && i >= back; ++back) {
                if (insn[i - back].id == X86_INS_MOV && insn[i - back].detail != nullptr) {
                    const auto& arg = insn[i - back].detail->x86;
                    if (arg.op_count == 2) {
                        if (arg.operands[0].type == X86_OP_REG && arg.operands[0].reg == X86_REG_EAX &&
                            arg.operands[1].type == X86_OP_IMM) {
                            ssn_load = true;
                        }
                        if (arg.operands[0].type == X86_OP_REG && arg.operands[0].reg == X86_REG_R10 &&
                            arg.operands[1].type == X86_OP_REG && arg.operands[1].reg == X86_REG_RCX) {
                            r10_load = true;
                        }
                    }
                }
            }
            if (ssn_load || r10_load) {
                scan.direct_syscall += 1;
            }
        }
    }
	if (count > 0) {
		cs_free(insn, count);
	}
    //сразу замечание, надо мерять количесто инструкций отностительно размера.
    if (jcc_count > (call_count * 4) && cmp_count > 30) {
        scan.asm_alert.push_back("Файл вероятно обфусцирован через ollwm");
        scan.asm_risk += 30;
        scan.ollwm_obs = true;
    }
    if (asm_result.ASM_SCAN.direct_syscall > 0) {
        scan.asm_alert.push_back("Есть direct syscall которые не используются стандартными компиляторами.Попытка обойти хукки");
        scan.asm_risk += 45;
    }
    return scan;
}
cap_disass rop_check(const RawFileData& raw_data, AnalysisResult& asm_result,size_t count,cs_insn* insn,csh handle,auto bytes) {
    auto& scan = asm_result.ASM_SCAN;
    if (raw_data.text_section_bytes.empty()) {
        return scan;
    }
    // В будущем выносить выбор CS_MODE_32 / CS_MODE_64 в зависимости от PE-заголовка
    
    if (count > 0) {
        size_t consecutive_nops = 0;
        bool nop_alert_triggered = false;

        for (size_t i = 0; i < count; ++i) {
            std::string mnemonic = insn[i].mnemonic;
            std::string op_str = insn[i].op_str;
            if (mnemonic == "nop") {
                consecutive_nops++;
                if (consecutive_nops >= 32 && !nop_alert_triggered) {
                    scan.asm_alert.push_back("Обнаружен NOP slide (32+ последовательных NOP)");//хотя их скок угодно быть может
                    scan.asm_risk += 15;
                    nop_alert_triggered = true;
                }
            }
            else {
                consecutive_nops = 0;
                nop_alert_triggered = false;
            }
            if (op_str.find("gs:[0x60]") != std::string::npos || op_str.find("gs:[96]") != std::string::npos) {
                if (!scan.anti_debug) {
                    scan.asm_risk += 15;
                    scan.anti_debug = true;
                    scan.asm_alert.push_back("Попытка чтения структуры PEB (maybe anti-debug)");
                }
            }
        }
        cs_free(insn, count);
    }
    size_t gadget_count = 0;
    scan.all_ret = 0;
    const size_t MAX_LOOKBACK = 12; // Смотрим максимум на 12 байт назад от ret но опять же тут можно как больше так и меньше

    for (size_t a = 0; a < bytes.size(); ++a) {
        if (bytes[a] == 0xC3 || bytes[a] == 0xCB) {
            scan.all_ret++;
            // Пробуем отступить назад на разное количество байт
            for (size_t offset = 2; offset <= MAX_LOOKBACK && offset <= a; ++offset) {
                size_t start_pos = a - offset;
                size_t len = offset + 1;

                cs_insn* g_insn = nullptr;
                size_t g_count = cs_disasm(handle, &bytes[start_pos], len, start_pos, 0, &g_insn);

                if (g_count > 1) { // Гаджет это хотя бы 2 инструкции (чет + RET) хотя в основе pop mov call
                    if (std::string(g_insn[g_count - 1].mnemonic) == "ret") {
                        bool valid_gadget = true;
                        for (size_t i = 0; i < g_count - 1; ++i) {
                            std::string m = g_insn[i].mnemonic;
                            // Исключаем мусор прерывания и переходы внутри гаджета
                            if (m == "int3" || m == "hlt" || m == "jmp" || m == "call") {
                                valid_gadget = false;
                                break;
                            }
                        }
                        if (valid_gadget) {
                            gadget_count++;
                        }
                    }
                }
                if (g_count > 0) {
                    cs_free(g_insn, g_count);
                }
            }
        }
    }

    if (gadget_count > 50) {
        scan.rop_count = static_cast<int>(gadget_count);
        scan.asm_risk += 25;
        scan.asm_alert.push_back("Высокая плотность ROP-подобных цепочек (" + std::to_string(gadget_count) + " шт.)");
        scan.rop_find = true;
    }
    return scan;
}

namespace disass {
	cap_disass CapDiss(const RawFileData& raw_data,AnalysisResult&asm_result){
		csh handle;
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
            return {};
        }
        const auto& bytes = raw_data.text_section_bytes;
        cs_insn* insn = nullptr;
        cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
        size_t count = cs_disasm(handle, bytes.data(), bytes.size(), 0x1000, 0, &insn);  
        cap_disass asm1 = rop_check(raw_data,asm_result,count,insn,handle,bytes);
		sys_and_ollwm_check(raw_data, asm_result, insn, asm1, count);
		return asm1;
	};
}
