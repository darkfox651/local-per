#pragma once
#include <windows.h>
#include <string>
#include <future>
#include <utility>
#include "imgui.h"
#include "../core/types.h"

struct AppState {
    char file_path[512] = "";
    bool is_analyzing = false;
    bool has_data = false;
    bool only_suspicious_imports = false;
    int selected_section = 0;

    std::string status_msg = "Готов к работе. Перетащите PE-файл в окно или выберите вручную.";
    RawFileData raw_data;
    AnalysisResult analysis_result;
    std::string error_msg;
    std::future<std::pair<RawFileData, AnalysisResult>> worker;
    ImGuiTextFilter import_filter;
};

void StartAnalysisTask(AppState& state);
void RenderAnalyzerUI(HWND hwnd, AppState& state);