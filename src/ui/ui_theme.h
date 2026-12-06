#pragma once
#include "imgui.h"
#include <string>

namespace ui_theme {

    // Палитра цветов (Obsidian Dark + Cyber Accents)
    inline constexpr ImVec4 BgMain = ImVec4(0.067f, 0.075f, 0.094f, 1.00f); // #111318
    inline constexpr ImVec4 BgCard = ImVec4(0.098f, 0.110f, 0.137f, 1.00f); // #191C23
    inline constexpr ImVec4 BgCardHover = ImVec4(0.125f, 0.141f, 0.176f, 1.00f); // #20242D
    inline constexpr ImVec4 BorderSubtle = ImVec4(0.176f, 0.200f, 0.251f, 1.00f); // #2D3340

    inline constexpr ImVec4 AccentBlue = ImVec4(0.231f, 0.510f, 0.965f, 1.00f); // #3B82F6
    inline constexpr ImVec4 AccentCyan = ImVec4(0.024f, 0.714f, 0.831f, 1.00f); // #06B6D4
    inline constexpr ImVec4 StatusSafe = ImVec4(0.063f, 0.725f, 0.506f, 1.00f); // #10B981
    inline constexpr ImVec4 StatusWarn = ImVec4(0.961f, 0.620f, 0.043f, 1.00f); // #F59E0B
    inline constexpr ImVec4 StatusDanger = ImVec4(0.937f, 0.267f, 0.267f, 1.00f); // #EF4444
    inline constexpr ImVec4 TextMuted = ImVec4(0.580f, 0.639f, 0.722f, 1.00f); // #94A3B8

    inline void ApplyModernTheme() {
        ImGuiStyle& style = ImGui::GetStyle();

        // Геометрия и отступы
        style.WindowPadding = ImVec2(16.0f, 16.0f);
        style.FramePadding = ImVec2(12.0f, 7.0f);
        style.CellPadding = ImVec2(10.0f, 8.0f);
        style.ItemSpacing = ImVec2(10.0f, 10.0f);
        style.ItemInnerSpacing = ImVec2(8.0f, 6.0f);
        style.ScrollbarSize = 12.0f;

        style.WindowRounding = 8.0f;
        style.ChildRounding = 8.0f;
        style.FrameRounding = 6.0f;
        style.PopupRounding = 6.0f;
        style.ScrollbarRounding = 6.0f;
        style.GrabRounding = 6.0f;
        style.TabRounding = 6.0f;

        style.WindowBorderSize = 0.0f;
        style.ChildBorderSize = 1.0f;
        style.FrameBorderSize = 1.0f;
        style.TabBorderSize = 0.0f;

        ImVec4* c = style.Colors;
        c[ImGuiCol_Text] = ImVec4(0.94f, 0.96f, 0.98f, 1.00f);
        c[ImGuiCol_TextDisabled] = TextMuted;
        c[ImGuiCol_WindowBg] = BgMain;
        c[ImGuiCol_ChildBg] = BgCard;
        c[ImGuiCol_PopupBg] = BgCard;
        c[ImGuiCol_Border] = BorderSubtle;
        c[ImGuiCol_FrameBg] = ImVec4(0.12f, 0.14f, 0.18f, 1.00f);
        c[ImGuiCol_FrameBgHovered] = ImVec4(0.16f, 0.19f, 0.24f, 1.00f);
        c[ImGuiCol_FrameBgActive] = ImVec4(0.20f, 0.23f, 0.30f, 1.00f);

        c[ImGuiCol_Button] = ImVec4(0.16f, 0.19f, 0.25f, 1.00f);
        c[ImGuiCol_ButtonHovered] = ImVec4(0.22f, 0.26f, 0.34f, 1.00f);
        c[ImGuiCol_ButtonActive] = AccentBlue;

        c[ImGuiCol_Header] = ImVec4(0.23f, 0.51f, 0.96f, 0.22f);
        c[ImGuiCol_HeaderHovered] = ImVec4(0.23f, 0.51f, 0.96f, 0.35f);
        c[ImGuiCol_HeaderActive] = ImVec4(0.23f, 0.51f, 0.96f, 0.50f);

        c[ImGuiCol_Tab] = ImVec4(0.11f, 0.13f, 0.16f, 1.00f);
        c[ImGuiCol_TabHovered] = ImVec4(0.23f, 0.51f, 0.96f, 0.40f);
        c[ImGuiCol_TabSelected] = AccentBlue;

        c[ImGuiCol_TableHeaderBg] = ImVec4(0.13f, 0.15f, 0.19f, 1.00f);
        c[ImGuiCol_TableBorderStrong] = BorderSubtle;
        c[ImGuiCol_TableBorderLight] = ImVec4(0.14f, 0.16f, 0.20f, 1.00f);
        c[ImGuiCol_TableRowBg] = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
        c[ImGuiCol_TableRowBgAlt] = ImVec4(1.00f, 1.00f, 1.00f, 0.02f);
        c[ImGuiCol_Separator] = BorderSubtle;
    }

    // Цветная плашка-бейдж (например: [PACKED], [OLLVM], [OK])
    inline void Badge(const char* label, const ImVec4& color) {
        ImVec4 bg = ImVec4(color.x, color.y, color.z, 0.16f);
        ImGui::PushStyleColor(ImGuiCol_Button, bg);
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, bg);
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, bg);
        ImGui::PushStyleColor(ImGuiCol_Text, color);
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(color.x, color.y, color.z, 0.45f));
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(8.0f, 3.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 4.0f);

        ImGui::SmallButton(label);

        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor(5);
    }

    // Карточка ключевой метрики на дашборде
    inline void MetricCard(const char* id, const char* title, const std::string& value,
        const std::string& subtitle, const ImVec4& accent, float width) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, BgCard);
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(accent.x, accent.y, accent.z, 0.35f));
        ImGui::BeginChild(id, ImVec2(width, 92.0f), true, ImGuiWindowFlags_NoScrollbar);

        ImGui::TextColored(TextMuted, "%s", title);
        ImGui::Spacing();
        ImGui::SetWindowFontScale(1.30f);
        ImGui::TextColored(accent, "%s", value.c_str());
        ImGui::SetWindowFontScale(1.0f);
        ImGui::TextDisabled("%s", subtitle.c_str());

        ImGui::EndChild();
        ImGui::PopStyleColor(2);
    }

} // namespace ui_theme