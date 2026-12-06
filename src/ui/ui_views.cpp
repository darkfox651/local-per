#include "ui_views.h"
#include "ui_theme.h"
#include "../core/parser.h"
#include "../core/analyzer.h"
#include "../core/save.h"
#include <commdlg.h>
#include <algorithm>
#include <format>
#include <unordered_set>

namespace {

    std::string OpenFileDialog(HWND owner) {
        char filename[MAX_PATH] = { 0 };
        OPENFILENAMEA ofn = { 0 };
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = owner;
        ofn.lpstrFilter = "PE Executables (*.exe;*.dll;*.sys)\0*.exe;*.dll;*.sys\0All Files (*.*)\0*.*\0";
        ofn.lpstrFile = filename;
        ofn.nMaxFile = MAX_PATH;
        ofn.Flags = OFN_DONTADDTORECENT | OFN_FILEMUSTEXIST;
        return GetOpenFileNameA(&ofn) ? std::string(filename) : "";
    }

    // Безопасная проверка: упакована ли конкретная секция (packed > 0)
    bool IsSectionPacked(const RawFileData& raw, const AnalysisResult& res, size_t sec_idx) {
        const auto& p_info = res.section_packed_info;
        if (sec_idx < raw.section_names.size()) {
            const std::string& target = raw.section_names[sec_idx];
            size_t limit = std::min(p_info.sec_name.size(), p_info.packed.size());
            for (size_t k = 0; k < limit; ++k) {
                if (p_info.sec_name[k] == target && p_info.packed[k] > 0) {
                    return true;
                }
            }
        }
        // На случай если packed индексируется напрямую по всем секциям файла
        if (p_info.sec_name.empty() && sec_idx < p_info.packed.size()) {
            return p_info.packed[sec_idx] > 0;
        }
        return false;
    }

    int CountPackedSections(const AnalysisResult& res) {
        int count = 0;
        for (short int flag : res.section_packed_info.packed) {
            if (flag > 0) count++;
        }
        if (count == 0 && res.text_packed) count = 1;
        return count;
    }

    bool IsSuspiciousApi(const std::string& func) {
        static const std::unordered_set<std::string> watch_list = {
            "OpenProcess", "WriteProcessMemory", "ReadProcessMemory", "CreateRemoteThread",
            "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
            "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW",
            "GetAsyncKeyState", "SetWindowsHookExW", "SetWindowsHookExA",
            "InternetOpenW", "InternetOpenA", "InternetOpenUrlW", "InternetReadFile",
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
            "LoadLibraryA", "LoadLibraryW", "GetProcAddress"
        };
        return watch_list.contains(func);
    }

    void RenderWelcomeScreen(HWND hwnd, AppState& state) {
        ImVec2 avail = ImGui::GetContentRegionAvail();
        float box_w = std::min(560.0f, avail.x - 40.0f);
        float box_h = 260.0f;

        ImGui::SetCursorPos(ImVec2((avail.x - box_w) * 0.5f, (avail.y - box_h) * 0.45f));
        ImGui::BeginChild("WelcomeBox", ImVec2(box_w, box_h), true);

        ImGui::Spacing();
        ImGui::SetWindowFontScale(1.35f);
        ImGui::TextColored(ui_theme::AccentCyan, "  PE ANALYZER // STATIC & HEURISTIC ENGINE");
        ImGui::SetWindowFontScale(1.0f);
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();

        if (state.is_analyzing) {
            ImGui::TextColored(ui_theme::StatusWarn, "  [Выполняется глубокий анализ бинарника...]");
            ImGui::Spacing();
            float progress = static_cast<float>(ImGui::GetTime() * 0.6f);
            progress = progress - static_cast<int>(progress);
            ImGui::ProgressBar(progress, ImVec2(-1.0f, 10.0f), "");
            ImGui::Spacing();
            ImGui::TextDisabled("  Парсинг PE-заголовков, расчет энтропии, дизассемблирование .text (Capstone)...");
        }
        else {
            ImGui::TextWrapped("  Перетащите исполняемый файл (.exe, .dll, .sys) прямо в это окно или выберите его через проводник.");
            ImGui::Spacing();
            ImGui::Spacing();

            ImGui::PushStyleColor(ImGuiCol_Button, ui_theme::AccentBlue);
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.30f, 0.58f, 0.98f, 1.0f));
            if (ImGui::Button("Выбрать PE-файл для анализа", ImVec2(-1.0f, 42.0f))) {
                std::string selected = OpenFileDialog(hwnd);
                if (!selected.empty()) {
                    strncpy_s(state.file_path, selected.c_str(), sizeof(state.file_path) - 1);
                    StartAnalysisTask(state);
                }
            }
            ImGui::PopStyleColor(2);

            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();
            ui_theme::Badge("LIEF Parser", ui_theme::AccentBlue); ImGui::SameLine();
            ui_theme::Badge("Capstone x64", ui_theme::AccentCyan); ImGui::SameLine();
            ui_theme::Badge("OLLVM & Syscall Detect", ui_theme::StatusWarn); ImGui::SameLine();
            ui_theme::Badge("Entropy & TLS", ui_theme::StatusSafe);
        }

        ImGui::EndChild();
    }

    void RenderDashboardTab(const RawFileData& raw, const AnalysisResult& res) {
        const auto& asm_scan = res.ASM_SCAN;
        int packed_count = CountPackedSections(res);

        // --- 1. ПОЛОСА ОБЩЕГО УРОВНЯ УГРОЗЫ ---
        ImVec4 risk_col = (res.risk_score < 35) ? ui_theme::StatusSafe :
            (res.risk_score < 70) ? ui_theme::StatusWarn : ui_theme::StatusDanger;
        const char* verdict = (res.risk_score < 35) ? "НИЗКИЙ РИСК (ЧИСТО)" :
            (res.risk_score < 70) ? "СРЕДНИЙ РИСК (ПОДОЗРИТЕЛЬНО)" :
            "ВЫСОКИЙ РИСК (ВРЕДОНОСНОЕ ПО / ОБФУСКАЦИЯ)";

        ImGui::PushStyleColor(ImGuiCol_PlotHistogram, risk_col);
        ImGui::ProgressBar(res.risk_score / 100.0f, ImVec2(-1.0f, 28.0f),
            std::format("ИНДЕКС УГРОЗЫ: {} / 100  —  {}", res.risk_score, verdict).c_str());
        ImGui::PopStyleColor();

        ImGui::Spacing();

        // --- 2. РЯД KPI-КАРТОЧЕК (ВКЛЮЧАЯ НОВЫЕ ПОЛЯ) ---
        float total_w = ImGui::GetContentRegionAvail().x;
        float spacing = ImGui::GetStyle().ItemSpacing.x;
        float card_w = (total_w - spacing * 3.0f) / 4.0f;

        // Карточка 1: OLLVM Обфускация (ollwm_obs)
        ui_theme::MetricCard(
            "CardOllvm",
            "OLLVM ОБФУСКАЦИЯ",
            asm_scan.ollwm_obs ? "ОБНАРУЖЕНА" : "НЕ НАЙДЕНА",
            asm_scan.ollwm_obs ? "Control Flow Flattening" : "Поток управления чист",
            asm_scan.ollwm_obs ? ui_theme::StatusDanger : ui_theme::StatusSafe,
            card_w
        );
        ImGui::SameLine();

        // Карточка 2: Direct Syscalls (direct_syscall)
        ui_theme::MetricCard(
            "CardSyscall",
            "DIRECT SYSCALLS",
            std::format("{} шт.", asm_scan.direct_syscall),
            asm_scan.direct_syscall > 0 ? "SSN + mov r10 (обход EDR)" : "Прямых вызовов нет",
            asm_scan.direct_syscall > 0 ? ui_theme::StatusDanger : ui_theme::StatusSafe,
            card_w
        );
        ImGui::SameLine();

        // Карточка 3: Упаковка (section_packed_info.packed)
        ui_theme::MetricCard(
            "CardPacked",
            "УПАКОВКА СЕКЦИЙ",
            packed_count > 0 ? std::format("ДА ({} секц.)", packed_count) : "НЕ УПАКОВАН",
            packed_count > 0 ? "Обнаружен криптор/пакер" : "Нормальная энтропия",
            packed_count > 0 ? ui_theme::StatusWarn : ui_theme::StatusSafe,
            card_w
        );
        ImGui::SameLine();

        // Карточка 4: Дизассемблер и Anti-Debug
        bool asm_suspicious = asm_scan.anti_debug || asm_scan.rop_find;
        ui_theme::MetricCard(
            "CardAsm",
            "ANTI-DEBUG / ROP",
            asm_scan.anti_debug ? "ANTI-DEBUG!" : (asm_scan.rop_find ? "ROP-ЦЕПОЧКИ" : "ЧИСТО"),
            std::format("ROP: {} | RET: {}", asm_scan.rop_count, asm_scan.all_ret),
            asm_suspicious ? ui_theme::StatusWarn : ui_theme::StatusSafe,
            card_w
        );

        ImGui::Spacing();

        // --- 3. ДВЕ КОЛОНКИ: МЕТАДАННЫЕ PE И СРАБАТЫВАНИЯ ЭВРИСТИКИ ---
        float col_h = ImGui::GetContentRegionAvail().y;
        ImGui::BeginChild("LeftMetaCol", ImVec2(total_w * 0.38f, col_h), true);
        ImGui::TextColored(ui_theme::AccentCyan, "МЕТАДАННЫЕ И ЗАГОЛОВКИ PE");
        ImGui::Separator();
        ImGui::Spacing();

        ImGui::Text("Всего секций: %d", raw.section_count);
        ImGui::Text("Entry Point:  0x%llX", raw.entry_point);
        ImGui::Text("Импортов:     %zu функций (%zu DLL)", raw.imported_functions.size(), raw.imported_dlls.size());

        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();

        // Цифровая подпись
        ImGui::TextColored(ui_theme::TextMuted, "Цифровая подпись:");
        if (raw.sig_info.has_signature) {
            ui_theme::Badge(raw.sig_info.is_valid ? "ПОДПИСЬ ВАЛИДНА" : "ПОДПИСЬ ПОВРЕЖДЕНА",
                raw.sig_info.is_valid ? ui_theme::StatusSafe : ui_theme::StatusDanger);
            for (size_t i = 0; i < raw.sig_info.subject.size(); ++i) {
                ImGui::BulletText("Кому: %s", raw.sig_info.subject[i].c_str());
                if (i < raw.sig_info.issuer.size()) {
                    ImGui::TextDisabled("   Кем:  %s", raw.sig_info.issuer[i].c_str());
                }
            }
        }
        else {
            ui_theme::Badge("НЕТ ЦИФРОВОЙ ПОДПИСИ", ui_theme::StatusWarn);
        }

        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();

        // TLS Callbacks
        ImGui::TextColored(ui_theme::TextMuted, "TLS Callbacks (Pre-Main):");
        if (raw.tls_info.cool_addr.empty()) {
            ImGui::TextDisabled("Отсутствуют");
        }
        else {
            ui_theme::Badge("АКТИВНЫ TLS CALLBACKS", ui_theme::StatusDanger);
            for (const auto& addr : raw.tls_info.cool_addr) {
                ImGui::BulletText("Callback VA: %s", addr.c_str());
            }
        }

        // Список упакованных секций из section_packed_info
        if (packed_count > 0 && !res.section_packed_info.sec_name.empty()) {
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();
            ImGui::TextColored(ui_theme::StatusWarn, "Упакованные секции:");
            size_t lim = std::min(res.section_packed_info.sec_name.size(), res.section_packed_info.packed.size());
            for (size_t i = 0; i < lim; ++i) {
                if (res.section_packed_info.packed[i] > 0) {
                    ImGui::BulletText("%s (код упаковки: %d)",
                        res.section_packed_info.sec_name[i].c_str(),
                        res.section_packed_info.packed[i]);
                }
            }
        }

        ImGui::EndChild();
        ImGui::SameLine();

        // Правая колонка: Алерты эвристики и ассемблера
        ImGui::BeginChild("RightAlertsCol", ImVec2(0.0f, col_h), true);
        ImGui::TextColored(ui_theme::AccentCyan, "ЖУРНАЛ ЭВРИСТИЧЕСКИХ СРАБАТЫВАНИЙ");
        ImGui::Separator();
        ImGui::Spacing();

        if (res.alerts.empty() && asm_scan.asm_alert.empty() && res.chains.empty()) {
            ImGui::TextColored(ui_theme::StatusSafe, "[+] Подозрительных паттернов и угроз не выявлено.");
        }
        else {
            if (!res.chains.empty()) {
                ImGui::TextColored(ui_theme::StatusDanger, "Поведенческие цепочки:");
                for (const auto& chain : res.chains) {
                    ImGui::TextColored(ui_theme::StatusDanger, "  [CHAIN] %s", chain.c_str());
                }
                ImGui::Spacing();
            }

            if (!res.alerts.empty()) {
                ImGui::TextColored(ui_theme::TextMuted, "Статический анализ и API (%zu):", res.alerts.size());
                for (const auto& alert : res.alerts) {
                    ImGui::TextColored(ImVec4(1.0f, 0.45f, 0.45f, 1.0f), "  [!] %s", alert.c_str());
                }
                ImGui::Spacing();
            }

            if (!asm_scan.asm_alert.empty()) {
                ImGui::TextColored(ui_theme::TextMuted, "Анализ машинного кода (.text) (%zu):", asm_scan.asm_alert.size());
                for (const auto& warn : asm_scan.asm_alert) {
                    ImGui::TextColored(ui_theme::StatusWarn, "  [ASM] %.*s", static_cast<int>(warn.size()), warn.data());
                }
            }
        }

        ImGui::EndChild();
    }

    void RenderSectionsTab(const RawFileData& raw, const AnalysisResult& res, AppState& state) {
        size_t count = std::min(raw.section_names.size(), raw.sections_entropy.size());
        if (state.is_analyzing && state.worker.valid()) {
            if (state.worker.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready) {
                try {
                    auto [raw, res] = state.worker.get();
                    state.is_analyzing = false;
                    if (!raw.is_pe) {
                        state.status_msg = "Ошибка: файл не является валидным PE или недоступен (проверь кириллицу в пути).";
                    }
                    else {
                        state.raw_data = std::move(raw);
                        state.analysis_result = std::move(res);
                        state.has_data = true;
                        state.status_msg = "Анализ успешно завершен.";
                    }
                }
                catch (const std::exception& e) {
                    state.is_analyzing = false;
                    state.status_msg = std::string("Исключение при анализе: ") + e.what();
                }
                catch (...) {
                    state.is_analyzing = false;
                    state.status_msg = "Неизвестная критическая ошибка в ядре анализатора.";
                }
            }
        }
        float table_h = ImGui::GetContentRegionAvail().y - 135.0f;
        if (ImGui::BeginTable("SectionsTable", 6,
            ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
            ImVec2(0.0f, table_h))) {

            ImGui::TableSetupColumn("Секция", ImGuiTableColumnFlags_WidthFixed, 100.0f);
            ImGui::TableSetupColumn("Статус упаковки", ImGuiTableColumnFlags_WidthFixed, 130.0f);
            ImGui::TableSetupColumn("Virtual Addr", ImGuiTableColumnFlags_WidthFixed, 110.0f);
            ImGui::TableSetupColumn("Raw Size", ImGuiTableColumnFlags_WidthFixed, 110.0f);
            ImGui::TableSetupColumn("Characteristics", ImGuiTableColumnFlags_WidthFixed, 120.0f);
            ImGui::TableSetupColumn("Энтропия (0.0 - 8.0)", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < count; ++i) {
                ImGui::TableNextRow();
                bool is_selected = (state.selected_section == static_cast<int>(i));
                bool packed = IsSectionPacked(raw, res, i);

                ImGui::TableSetColumnIndex(0);
                if (ImGui::Selectable(raw.section_names[i].c_str(), is_selected, ImGuiSelectableFlags_SpanAllColumns)) {
                    state.selected_section = static_cast<int>(i);
                }

                ImGui::TableSetColumnIndex(1);
                if (packed) {
                    ui_theme::Badge("PACKED", ui_theme::StatusDanger);
                }
                else {
                    ui_theme::Badge("NORMAL", ui_theme::StatusSafe);
                }

                ImGui::TableSetColumnIndex(2);
                ImGui::Text("0x%llX", raw.section_virtual_add[i]);

                ImGui::TableSetColumnIndex(3);
                ImGui::Text("%llu B", raw.section_raw_size[i]);

                ImGui::TableSetColumnIndex(4);
                ImGui::Text("0x%X", raw.section_character[i]);

                ImGui::TableSetColumnIndex(5);
                double ent = raw.sections_entropy[i].comparison.entropy_all;
                ImVec4 e_col = (ent > 7.0) ? ui_theme::StatusDanger :
                    (ent > 6.2) ? ui_theme::StatusWarn : ui_theme::StatusSafe;
                ImGui::PushStyleColor(ImGuiCol_PlotHistogram, e_col);
                ImGui::ProgressBar(static_cast<float>(ent / 8.0), ImVec2(-1.0f, 18.0f), std::format("{:.2f}", ent).c_str());
                ImGui::PopStyleColor();
            }
            ImGui::EndTable();
        }

        // Нижняя карточка деталей выбранной секции
        if (state.selected_section >= 0 && static_cast<size_t>(state.selected_section) < count) {
            const auto& sec_ent = raw.sections_entropy[state.selected_section];
            const auto& comp = sec_ent.comparison;

            ImGui::BeginChild("SectionDetailsBox", ImVec2(0.0f, 0.0f), true);
            ImGui::TextColored(ui_theme::AccentCyan, "Детальный профиль энтропии секции [ %s ]:", sec_ent.section_name.c_str());
            ImGui::Separator();
            ImGui::Text("Общая: %.3f   |   Без 0x00 (NULL): %.3f   |   Без 0x90 (NOP): %.3f   |   Без 0xCC (INT3): %.3f",
                comp.entropy_all, comp.entropy_no_null, comp.entropy_no_nop, comp.entropy_no_int3);

            if (!sec_ent.found_signatures.empty()) {
                for (const auto& sig : sec_ent.found_signatures) {
                    if (sig.found) {
                        ImGui::TextColored(ui_theme::StatusWarn,
                            "[!] Внутри секции обнаружена вложенная сигнатура (Type ID: %d) на смещении 0x%zX",
                            static_cast<int>(sig.type), sig.offset);
                    }
                }
            }
            else {
                ImGui::TextDisabled("Вложенных файловых сигнатур внутри секции не обнаружено.");
            }
            ImGui::EndChild();
        }
    }

    void RenderImportsTab(const RawFileData& raw, AppState& state) {
        state.import_filter.Draw("Фильтр API...", 280.0f);
        ImGui::SameLine();
        ImGui::Checkbox("Только подозрительные функции", &state.only_suspicious_imports);

        ImGui::Spacing();
        float h = ImGui::GetContentRegionAvail().y;

        // Левая панель: DLL
        ImGui::BeginChild("DllPanel", ImVec2(280.0f, h), true);
        ImGui::TextColored(ui_theme::AccentCyan, "БИБЛИОТЕКИ (%zu)", raw.imported_dlls.size());
        ImGui::Separator();
        for (const auto& dll : raw.imported_dlls) {
            ImGui::BulletText("%s", dll.c_str());
        }
        ImGui::EndChild();

        ImGui::SameLine();

        // Правая панель: Функции
        ImGui::BeginChild("FuncPanel", ImVec2(0.0f, h), true);
        ImGui::TextColored(ui_theme::AccentCyan, "ИМПОРТИРУЕМЫЕ ФУНКЦИИ (%zu)", raw.imported_functions.size());
        ImGui::Separator();

        for (const auto& func : raw.imported_functions) {
            bool susp = IsSuspiciousApi(func);
            if (state.only_suspicious_imports && !susp) continue;
            if (!state.import_filter.PassFilter(func.c_str())) continue;

            if (susp) {
                ImGui::TextColored(ui_theme::StatusDanger, "[SUSPECT] %s", func.c_str());
            }
            else {
                ImGui::TextUnformatted(func.c_str());
            }
        }
        ImGui::EndChild();
    }

} // namespace

void StartAnalysisTask(AppState& state) {
    if (state.is_analyzing || strlen(state.file_path) == 0) return;

    state.is_analyzing = true;
    state.has_data = false;
    state.error_msg.clear();
    state.selected_section = 0;
    state.status_msg = "Идет парсинг заголовков и дизассемблирование...";
    std::string target = state.file_path;

    state.worker = std::async(std::launch::async, [target]() {
        RawFileData raw = parser::parse_binary(target);
        AnalysisResult res;
        if (raw.is_pe) {
            res = analyzer::analyze(raw);
        }
        return std::make_pair(std::move(raw), std::move(res));
        });
}
void RenderAnalyzerUI(HWND hwnd, AppState& state) {
    // Проверка завершения фонового потока
    if (state.is_analyzing && state.worker.valid()) {
        if (state.worker.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready) {
            auto [raw, res] = state.worker.get();
            state.raw_data = std::move(raw);
            state.analysis_result = std::move(res);
            state.is_analyzing = false;
            state.has_data = true;
            state.status_msg = "Анализ успешно завершен.";
        }
    }

    const ImGuiViewport* viewport = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(viewport->WorkPos);
    ImGui::SetNextWindowSize(viewport->WorkSize);
    ImGuiWindowFlags flags = ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings;

    ImGui::Begin("PE Analyzer Root", nullptr, flags);

    // --- ВЕРХНИЙ ТУЛБАР ---
    ImGui::SetNextItemWidth(ImGui::GetContentRegionAvail().x - 375.0f);
    ImGui::InputTextWithHint("##filepath", "Путь к PE-файлу (.exe / .dll / .sys)...", state.file_path, IM_ARRAYSIZE(state.file_path));
    ImGui::SameLine();

    if (ImGui::Button("Обзор...", ImVec2(95, 0))) {
        std::string selected = OpenFileDialog(hwnd);
        if (!selected.empty()) {
            strncpy_s(state.file_path, selected.c_str(), sizeof(state.file_path) - 1);
            StartAnalysisTask(state);
        }
    }
    ImGui::SameLine();

    ImGui::BeginDisabled(state.is_analyzing || strlen(state.file_path) == 0);
    ImGui::PushStyleColor(ImGuiCol_Button, ui_theme::AccentBlue);
    if (ImGui::Button("Анализировать", ImVec2(130, 0))) {
        StartAnalysisTask(state);
    }
    ImGui::PopStyleColor();
    ImGui::EndDisabled();
    ImGui::SameLine();

    ImGui::BeginDisabled(!state.has_data);
    if (ImGui::Button("Сохранить отчет", ImVec2(130, 0))) {
        std::string out = std::string(state.file_path) + "_report.txt";
        if (save_result::save_report_to_file(out, state.raw_data, state.analysis_result)) {
            state.status_msg = "Отчет сохранен: " + out;
        }
        else {
            state.status_msg = "Ошибка записи файла отчета!";
        }
    }
    ImGui::EndDisabled();

    ImGui::TextDisabled("Статус: %s", state.status_msg.c_str());
    ImGui::Spacing();

    // --- КОНТЕНТ ---
    if (!state.has_data) {
        RenderWelcomeScreen(hwnd, state);
    }
    else {
        if (ImGui::BeginTabBar("MainWorkspaceTabs")) {
            if (ImGui::BeginTabItem("  Обзор и Угрозы  ")) {
                ImGui::Spacing();
                RenderDashboardTab(state.raw_data, state.analysis_result);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("  Секции и Энтропия  ")) {
                ImGui::Spacing();
                RenderSectionsTab(state.raw_data, state.analysis_result, state);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("  Таблица Импортов  ")) {
                ImGui::Spacing();
                RenderImportsTab(state.raw_data, state);
                ImGui::EndTabItem();
            }
            ImGui::EndTabBar();
        }
    }

    ImGui::End();
}