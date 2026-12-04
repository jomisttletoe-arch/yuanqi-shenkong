//! Deep-space theme: dark navy panels, cyan for download / live
//! state, gold for upload / branding — the same palette as the
//! 元启深空 logo (`assets/logo.png.b64`, hexagonal circuit board with a
//! golden crescent on deep blue). All colors live here so the whole
//! window stays coherent.

use egui::{Color32, CornerRadius, Frame, Margin, RichText, Stroke, Ui, Visuals};

/// Window background, deepest blue.
pub const BG: Color32 = Color32::from_rgb(0x05, 0x0E, 0x1F);
/// Panel background.
pub const PANEL: Color32 = Color32::from_rgb(0x0A, 0x1A, 0x33);
/// Card background, one step lighter than the panel.
pub const CARD: Color32 = Color32::from_rgb(0x0E, 0x24, 0x45);
/// Card background for the highlighted / live area.
pub const CARD_LIVE: Color32 = Color32::from_rgb(0x11, 0x2C, 0x52);
/// Hairline borders.
pub const BORDER: Color32 = Color32::from_rgb(0x1E, 0x3D, 0x66);
/// Primary text.
pub const TEXT: Color32 = Color32::from_rgb(0xE8, 0xF0, 0xFA);
/// Secondary text.
pub const MUTED: Color32 = Color32::from_rgb(0x93, 0xA9, 0xC4);
/// Cyan: download curve, connected state, primary actions.
pub const CYAN: Color32 = Color32::from_rgb(0x2D, 0xD4, 0xEE);
/// Gold: upload curve and branding accents (the crescent).
pub const GOLD: Color32 = Color32::from_rgb(0xF5, 0xC4, 0x51);
/// Green for a healthy running state.
pub const GREEN: Color32 = Color32::from_rgb(0x3D, 0xD9, 0x7A);
/// Amber for connecting / warning states.
pub const AMBER: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);
/// Red for errors and destructive actions.
pub const RED: Color32 = Color32::from_rgb(0xF8, 0x71, 0x71);
/// Text on a filled cyan/gold button.
pub const ON_ACCENT: Color32 = Color32::from_rgb(0x04, 0x14, 0x26);

/// Install the theme on the egui context (called once at startup).
pub fn apply(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.dark_mode = true;
    visuals.override_text_color = Some(TEXT);
    visuals.window_fill = PANEL;
    visuals.panel_fill = PANEL;
    visuals.faint_bg_color = CARD;
    visuals.extreme_bg_color = BG;
    visuals.code_bg_color = BG;
    visuals.hyperlink_color = CYAN;
    visuals.warn_fg_color = AMBER;
    visuals.error_fg_color = RED;
    visuals.selection.bg_fill = Color32::from_rgb(0x15, 0x4A, 0x6B);
    visuals.selection.stroke = Stroke::new(1.0_f32, CYAN);

    let w = &mut visuals.widgets;
    w.noninteractive.bg_fill = CARD;
    w.noninteractive.weak_bg_fill = CARD;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.noninteractive.corner_radius = CornerRadius::same(8);

    w.inactive.bg_fill = CARD_LIVE;
    w.inactive.weak_bg_fill = CARD_LIVE;
    w.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    w.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.inactive.corner_radius = CornerRadius::same(8);

    w.hovered.bg_fill = Color32::from_rgb(0x16, 0x3A, 0x66);
    w.hovered.weak_bg_fill = Color32::from_rgb(0x16, 0x3A, 0x66);
    w.hovered.bg_stroke = Stroke::new(1.0_f32, CYAN);
    w.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.hovered.corner_radius = CornerRadius::same(8);

    w.active.bg_fill = Color32::from_rgb(0x1B, 0x4A, 0x7D);
    w.active.weak_bg_fill = Color32::from_rgb(0x1B, 0x4A, 0x7D);
    w.active.bg_stroke = Stroke::new(1.0_f32, GOLD);
    w.active.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.active.corner_radius = CornerRadius::same(8);

    w.open.bg_fill = CARD_LIVE;
    w.open.weak_bg_fill = CARD_LIVE;
    w.open.bg_stroke = Stroke::new(1.0_f32, CYAN);
    w.open.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.open.corner_radius = CornerRadius::same(8);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.interact_size.y = 26.0;
    use egui::{FontFamily, FontId, TextStyle};
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(20.0, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(14.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(12.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(13.0, FontFamily::Monospace),
    );
    ctx.set_style(style);
}

/// A rounded card frame used for every grouped section.
pub fn card() -> Frame {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(12))
}

/// Section heading inside a card: gold bar + bold label.
pub fn section_title(ui: &mut Ui, text: &str) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(4.0, 16.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, CornerRadius::same(2), GOLD);
        ui.label(RichText::new(text).strong().size(15.0).color(TEXT));
    });
    ui.add_space(4.0);
}

/// Small muted helper text under a field.
pub fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).small().color(MUTED));
}

/// A status pill: colored dot + label on a tinted rounded chip.
/// `color` is the state color (green live, amber busy, muted off,
/// red error).
pub fn status_pill(ui: &mut Ui, label: &str, color: Color32) {
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 36);
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, color))
        .corner_radius(CornerRadius::same(255))
        .inner_margin(Margin::symmetric(10, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(egui::vec2(9.0, 9.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 4.5, color);
                ui.label(RichText::new(label).strong().color(TEXT));
            });
        });
}

/// Primary action button (filled cyan). Returns the response.
pub fn primary_button(ui: &mut Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).strong().color(ON_ACCENT))
            .fill(CYAN)
            .corner_radius(CornerRadius::same(8)),
    )
}

/// Big one-click feature navigation button. `active` fills it cyan.
pub fn nav_button(ui: &mut Ui, text: &str, active: bool) -> egui::Response {
    let (fill, fg) = if active {
        (CYAN, ON_ACCENT)
    } else {
        (CARD_LIVE, TEXT)
    };
    ui.add(
        egui::Button::new(RichText::new(text).strong().size(15.0).color(fg))
            .fill(fill)
            .corner_radius(CornerRadius::same(10))
            .min_size(egui::vec2(150.0, 38.0)),
    )
}

/// Error banner: red-tinted card with the message. Errors must be
/// impossible to miss (visible error states requirement).
pub fn error_banner(ui: &mut Ui, text: &str) {
    Frame::new()
        .fill(Color32::from_rgba_unmultiplied(0xF8, 0x71, 0x71, 30))
        .stroke(Stroke::new(1.0_f32, RED))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(RED).strong());
        });
}

/// Warning banner (amber), e.g. opt-in features are enabled.
pub fn warning_banner(ui: &mut Ui, text: &str) {
    Frame::new()
        .fill(Color32::from_rgba_unmultiplied(0xFB, 0xBF, 0x24, 28))
        .stroke(Stroke::new(1.0_f32, AMBER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(AMBER).small());
        });
}
