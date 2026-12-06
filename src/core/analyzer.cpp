#include "analyzer.h"
#include "disass.h"
#include "types.h"
#include <unordered_set>
#include <algorithm>
#include<format>
struct BehaviorRule {
    std::vector<std::string> required_apis;
    std::string alert_message;
    int weight;
};
void packed_check(const RawFileData& raw_data, AnalysisResult& result) {
    for (int i = 0;i < raw_data.section_count;i++) {
        if (raw_data.section_virtual_size > raw_data.section_size) {
            result.section_packed_info.packed.push_back(1);
        }
    }
}
void check_entropy_sec(const RawFileData& raw_data, AnalysisResult& result) {
    for (const SectionEntropyData& sec_data : raw_data.sections_entropy) {
        const std::string& name = sec_data.section_name;
        const EntropyComparison& comp = sec_data.comparison;

        double all_ent = comp.entropy_all;
        double ex_all_ent = comp.entropy_no_null;

        // Порядок вычитания исправлен: без нулей энтропия выше
        if ((ex_all_ent - all_ent) > 1.5 && ex_all_ent > 7.0) {
            result.section_packed_info.sec_name.push_back(name);
            result.alerts.push_back("Секция " + name + " маскирует высокую энтропию!");
            result.risk_score += 30;
        }

        for (const MatchResult& match : sec_data.found_signatures) {
            if (match.found) {
                if (match.type == EntropyFinding::ImagePng || match.type == EntropyFinding::ImageJpg) {
                    result.alerts.push_back("В секции " + name + " найдена сигнатура картинки на смещении 0x" + std::to_string(match.offset));
                }
                else if (match.type == EntropyFinding::CompressedZlib) {
                    result.alerts.push_back("В секции " + name + " найдена сигнатура архива на смещении 0x" + std::to_string(match.offset));
                }
                else if (match.type == EntropyFinding::EncryptedPayload || match.type == EntropyFinding::PackedCode) {
                    result.alerts.push_back("В секции " + name + " найден упакованный код на смещении 0x" + std::to_string(match.offset));
                }
            }
        }
    }
}

void check_tls_callbacks(const RawFileData& raw_data, AnalysisResult& result) {
    const auto& tls = raw_data.tls_info;
    if (tls.addr.empty()) {
        return;
    }
    result.alerts.push_back(
        std::format("Обнаружена секция TLS с {} callback-адресами", tls.addr.size())
    );

    for (size_t i = 0; i < tls.addr.size(); ++i) {
        uint64_t cb_addr = tls.addr[i];
        if (cb_addr != raw_data.entry_point) {
            result.risk_score += 25;
            result.alerts.push_back(
                std::format("Подозрительный TLS Callback [{}]: адрес 0x{:X} исполняется ДО точки входа (0x{:X})",
                    i, cb_addr, raw_data.entry_point)
            );
        }
    }
    if (tls.addr.size() > 1) {
        result.risk_score += 20;
        result.alerts.push_back("Высокий риск: Найдено несколько TLS Callbacks! Вероятна скрытая инициализация или антиотладка.");
    }
}
void check_initial_func(const RawFileData& raw_data, AnalysisResult& result) {
    std::unordered_set<std::string> import(raw_data.imported_functions.begin(), raw_data.imported_functions.end());

    const std::vector<BehaviorRule> rules = {
        {
            {"OpenProcess", "WriteProcessMemory", "CreateRemoteThread"},
            "Критическая угроза: Обнаружена классическая цепочка внедрения кода (Process Injection)!",
            60
        },
        {
            {"VirtualAllocEx", "WriteProcessMemory"},
            "Подозрение на выделение и запись памяти в сторонний процесс.",
            30
        },
        {
            {"CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW"},
            "Подозрительная активность: Программа собирает список запущенных процессов в системе.",
            15
        },
        {
            {"GetAsyncKeyState", "SetWindowsHookExW"},
            "Аномалия: Обнаружен импорт функций, характерных для кейлоггеров (перехват ввода).",
            40
        },
        {
            {"InternetOpenW", "InternetOpenUrlW", "InternetReadFile"},
            "Связка сетевой активности: Программа способна скрытно скачивать файлы из сети (Возможен дроппер).",
            25
        },
        {
            {"GetThreadContext","QueueUserAPC","SetThreadContext"},
            "Программа работает с контекстом потока, возможно изменeние RIP.",
            25
        },
        {
            {"CreateTimerQueueTimer","Sleep"},//тут важно понимать что я не проверяю выделяется память или нет, считаем что такой набор функций странный
            "Возможное выполнение полезной нагрузки по через RTC в секции .text",
           10 
        }

    };

    for (const auto& rule : rules) {
        bool all_matches = true;
        for (const auto& api : rule.required_apis) {
            if (import.find(api) == import.end()) {
                all_matches = false;
                break;
            }
        }
        if (all_matches) {
            result.risk_score += rule.weight;
            result.alerts.push_back(rule.alert_message);
        }
    }
}

namespace analyzer {
    AnalysisResult analyze(const RawFileData& raw_data) {
        AnalysisResult result;

        // Последовательно наполняем один и тот же объект result
        check_initial_func(raw_data, result);
        check_entropy_sec(raw_data, result);
        check_tls_callbacks(raw_data, result);
        packed_check(raw_data, result);
        result.ASM_SCAN = disass::CapDiss(raw_data, result);
           
        // Гарантируем, что риск не превысит 100%
        result.risk_score = std::min(100, result.risk_score);

        return result;
    }
} // namespace analyzeralyzer