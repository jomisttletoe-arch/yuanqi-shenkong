//! Light theme, in the plain style of mainstream remote-control
//! and utility software: white / light-grey surfaces, dark text,
//! one conventional blue for primary actions, small corner
//! radii, hairline borders. No gradients, no glow. The logo
//! keeps its own colours; everything around it stays quiet.
//! All colors live here so the whole window stays coherent.

use egui::{Color32, CornerRadius, Frame, Margin, RichText, Stroke, Ui, Visuals};

/// Window / graph background, light grey.
pub const BG: Color32 = Color32::from_rgb(0xF3, 0xF5, 0xF8);
/// Panel background (top bar, side column, centre).
pub const PANEL: Color32 = Color32::from_rgb(0xF7, 0xF8, 0xFA);
/// Card background: white on the light-grey panel.
pub const CARD: Color32 = Color32::WHITE;
/// Selected / live row background, pale blue.
pub const CARD_LIVE: Color32 = Color32::from_rgb(0xE8, 0xEF, 0xFB);
/// Hairline borders.
pub const BORDER: Color32 = Color32::from_rgb(0xD7, 0xDE, 0xE8);
/// Primary text.
pub const TEXT: Color32 = Color32::from_rgb(0x1C, 0x27, 0x33);
/// Secondary text.
pub const MUTED: Color32 = Color32::from_rgb(0x64, 0x74, 0x8B);
/// Primary blue: main buttons, download curve, active tab.
pub const PRIMARY: Color32 = Color32::from_rgb(0x25, 0x63, 0xEB);
/// Upload curve orange (the one warm accent, graph only).
pub const UPLOAD: Color32 = Color32::from_rgb(0xD9, 0x77, 0x06);
/// Green for a healthy running state.
pub const GREEN: Color32 = Color32::from_rgb(0x15, 0x80, 0x3D);
/// Amber for connecting / warning states.
pub const AMBER: Color32 = Color32::from_rgb(0xB4, 0x53, 0x09);
/// Red for errors and destructive actions.
pub const RED: Color32 = Color32::from_rgb(0xDC, 0x26, 0x26);
/// Text on a filled primary/red button.
pub const ON_ACCENT: Color32 = Color32::WHITE;

/// Install the theme on the egui context (called once at startup).
pub fn apply(ctx: &egui::Context) {
    let mut visuals = Visuals::light();
    visuals.dark_mode = false;
    visuals.override_text_color = Some(TEXT);
    visuals.window_fill = CARD;
    visuals.panel_fill = PANEL;
    visuals.faint_bg_color = BG;
    visuals.extreme_bg_color = CARD;
    visuals.code_bg_color = BG;
    visuals.hyperlink_color = PRIMARY;
    visuals.warn_fg_color = AMBER;
    visuals.error_fg_color = RED;
    visuals.selection.bg_fill = CARD_LIVE;
    visuals.selection.stroke = Stroke::new(1.0_f32, PRIMARY);

    let w = &mut visuals.widgets;
    w.noninteractive.bg_fill = CARD;
    w.noninteractive.weak_bg_fill = BG;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.noninteractive.corner_radius = CornerRadius::same(6);

    w.inactive.bg_fill = CARD;
    w.inactive.weak_bg_fill = CARD;
    w.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    w.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.inactive.corner_radius = CornerRadius::same(6);

    w.hovered.bg_fill = Color32::from_rgb(0xEE, 0xF3, 0xFB);
    w.hovered.weak_bg_fill = Color32::from_rgb(0xEE, 0xF3, 0xFB);
    w.hovered.bg_stroke = Stroke::new(1.0_f32, PRIMARY);
    w.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.hovered.corner_radius = CornerRadius::same(6);

    w.active.bg_fill = CARD_LIVE;
    w.active.weak_bg_fill = CARD_LIVE;
    w.active.bg_stroke = Stroke::new(1.0_f32, PRIMARY);
    w.active.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.active.corner_radius = CornerRadius::same(6);

    w.open.bg_fill = CARD;
    w.open.weak_bg_fill = CARD;
    w.open.bg_stroke = Stroke::new(1.0_f32, PRIMARY);
    w.open.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.open.corner_radius = CornerRadius::same(6);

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

/// A plain white group box with a hairline border, used for
/// every grouped section.
pub fn card() -> Frame {
    Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
}

/// Section heading inside a card: plain bold dark text.
pub fn section_title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).strong().size(15.0).color(TEXT));
    ui.add_space(4.0);
}

/// Small muted helper text under a field.
pub fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).small().color(MUTED));
}

/// A status pill: colored dot + label on a pale tinted chip.
/// `color` is the state color (green live, amber busy, muted
/// off, red error).
pub fn status_pill(ui: &mut Ui, label: &str, color: Color32) {
    let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 22);
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, BORDER))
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

/// Primary action button (filled blue, white text).
pub fn primary_button(ui: &mut Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).strong().color(ON_ACCENT))
            .fill(PRIMARY)
            .corner_radius(CornerRadius::same(6)),
    )
}

/// Feature tab button. `active` fills it blue with white text;
/// inactive tabs are plain white with a hairline border, like a
/// standard toolbar tab strip.
pub fn nav_button(ui: &mut Ui, text: &str, active: bool) -> egui::Response {
    let (fill, fg) = if active {
        (PRIMARY, ON_ACCENT)
    } else {
        (CARD, TEXT)
    };
    ui.add(
        egui::Button::new(RichText::new(text).strong().size(15.0).color(fg))
            .fill(fill)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .corner_radius(CornerRadius::same(6))
            .min_size(egui::vec2(150.0, 36.0)),
    )
}

/// Error banner: pale red box with dark red text. Errors must
/// be impossible to miss (visible error states requirement).
pub fn error_banner(ui: &mut Ui, text: &str) {
    Frame::new()
        .fill(Color32::from_rgb(0xFE, 0xF2, 0xF2))
        .stroke(Stroke::new(1.0_f32, RED))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(RED).strong());
        });
}

/// Warning banner (pale amber), e.g. opt-in features enabled.
pub fn warning_banner(ui: &mut Ui, text: &str) {
    Frame::new()
        .fill(Color32::from_rgb(0xFF, 0xFB, 0xEB))
        .stroke(Stroke::new(1.0_f32, AMBER))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(AMBER).small());
        });
}
