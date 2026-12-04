//! Live traffic card: real-time upload/download rate curves plus
//! current rates and session totals.
//!
//! The backend samples cumulative byte counters once a second and
//! sends them as `BackendEvent::Traffic`; this view feeds them
//! into a bounded [`RateHistory`] (120 samples = 2 minutes) and
//! paints both curves with egui's painter — cyan download, gold
//! upload, matching the logo palette. The card is rendered at the
//! top of the central panel whenever either role is connected, so
//! the graph is always visible while connected; when idle it shows
//! the flat history and the session totals instead of vanishing.

use crate::theme;
use egui::{Color32, CornerRadius, Pos2, RichText, Stroke, Ui};
use std::time::Instant;
use yuanqi_shenkong::stats::{
    format_bytes, format_rate, RateHistory, TrafficSnapshot, DEFAULT_HISTORY_CAP,
};

/// UI-side traffic state: rate history plus the latest totals.
pub struct TrafficView {
    history: RateHistory,
    operator: TrafficSnapshot,
    client: TrafficSnapshot,
    last_sample: Option<Instant>,
}

impl Default for TrafficView {
    fn default() -> Self {
        TrafficView {
            history: RateHistory::new(DEFAULT_HISTORY_CAP),
            operator: TrafficSnapshot::default(),
            client: TrafficSnapshot::default(),
            last_sample: None,
        }
    }
}

impl TrafficView {
    /// Feed one backend sample (cumulative counters per role).
    /// Elapsed time is measured here, so a dropped sample widens
    /// the window instead of inflating the rate.
    pub fn on_sample(&mut self, operator: TrafficSnapshot, client: TrafficSnapshot) {
        let now = Instant::now();
        let elapsed = self
            .last_sample
            .map(|t| now.duration_since(t).as_secs_f64())
            .unwrap_or(1.0);
        self.last_sample = Some(now);
        self.operator = operator;
        self.client = client;
        self.history.sample(operator.combined(client), elapsed);
    }

    pub fn totals(&self) -> TrafficSnapshot {
        self.operator.combined(self.client)
    }

    /// Render the traffic card. `connected` drives the heading and
    /// the idle hint; the curves and numbers render either way.
    pub fn show(&self, ui: &mut Ui, connected: bool) {
        let current = self.history.current();
        let totals = self.totals();
        theme::card().show(ui, |ui| {
            ui.horizontal(|ui| {
                theme::section_title(ui, "流量 Traffic");
                if connected {
                    theme::status_pill(ui, "实时 live", theme::GREEN);
                } else {
                    theme::status_pill(ui, "未连接 idle", theme::MUTED);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "峰值 peak {}",
                            format_rate(self.history.peak_bps())
                        ))
                        .small()
                        .color(theme::MUTED),
                    );
                });
            });

            // Current rates + totals, big enough to read at a glance.
            ui.horizontal(|ui| {
                rate_readout(ui, "↓ 下载 down", current.down_bps, theme::CYAN);
                ui.add_space(18.0);
                rate_readout(ui, "↑ 上传 up", current.up_bps, theme::GOLD);
                ui.add_space(18.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("本次合计 total").small().color(theme::MUTED));
                    ui.label(
                        RichText::new(format!(
                            "↓ {}   ↑ {}",
                            format_bytes(totals.down_bytes),
                            format_bytes(totals.up_bytes)
                        ))
                        .strong()
                        .size(16.0)
                        .color(theme::TEXT),
                    );
                });
            });

            self.graph(ui);

            // Per-role breakdown: which connection carries the bytes.
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "操作端 operator  ↓ {}  ↑ {}",
                        format_bytes(self.operator.down_bytes),
                        format_bytes(self.operator.up_bytes)
                    ))
                    .small()
                    .color(theme::MUTED),
                );
                ui.separator();
                ui.label(
                    RichText::new(format!(
                        "本机客户端 client  ↓ {}  ↑ {}",
                        format_bytes(self.client.down_bytes),
                        format_bytes(self.client.up_bytes)
                    ))
                    .small()
                    .color(theme::MUTED),
                );
                if !connected {
                    ui.separator();
                    ui.label(
                        RichText::new("连接后这里显示实时曲线 connect to see live curves")
                            .small()
                            .color(theme::MUTED),
                    );
                }
            });
        });
    }

    /// Paint the two rate curves (download cyan, upload gold) over
    /// the retained window, newest sample at the right edge.
    fn graph(&self, ui: &mut Ui) {
        let height = 110.0;
        let width = ui.available_width();
        let (rect, _resp) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(8), theme::BG);
        painter.rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0_f32, theme::BORDER),
            egui::StrokeKind::Inside,
        );

        // Horizontal gridlines at 25/50/75% of the scale.
        let peak = self.history.window_peak_bps();
        // Scale: window peak with headroom, at least 1 KiB/s so an
        // idle graph is flat at the bottom instead of noise-scaled.
        let scale = (peak * 1.15).max(1024.0);
        for frac in [0.25_f32, 0.5, 0.75] {
            let y = rect.bottom() - frac * rect.height();
            painter.line_segment(
                [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
                Stroke::new(1.0_f32, theme::BORDER),
            );
        }
        // Scale label, top-left inside the plot.
        painter.text(
            Pos2::new(rect.left() + 8.0, rect.top() + 6.0),
            egui::Align2::LEFT_TOP,
            format_rate(scale),
            egui::FontId::proportional(11.0),
            theme::MUTED,
        );
        painter.text(
            Pos2::new(rect.right() - 8.0, rect.bottom() - 6.0),
            egui::Align2::RIGHT_BOTTOM,
            "最近 2 分钟 last 2 min",
            egui::FontId::proportional(11.0),
            theme::MUTED,
        );

        let samples = self.history.samples();
        let cap = self.history.cap().max(2) as f32;
        let x_of = |i: usize| -> f32 {
            // Right-aligned: the newest sample sits at the right
            // edge even before the window fills up.
            let back = (samples.len() - 1 - i) as f32;
            rect.right() - (back / (cap - 1.0)) * rect.width()
        };
        let y_of = |bps: f64| -> f32 {
            let frac = (bps / scale).clamp(0.0, 1.0) as f32;
            rect.bottom() - frac * (rect.height() - 8.0) - 2.0
        };

        for (pick_down, color) in [(true, theme::CYAN), (false, theme::GOLD)] {
            if samples.len() < 2 {
                break;
            }
            let points: Vec<Pos2> = samples
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    Pos2::new(x_of(i), y_of(if pick_down { s.down_bps } else { s.up_bps }))
                })
                .collect();
            // Soft fill under the curve, then the curve itself.
            let fill = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 42);
            let mut mesh = egui::Mesh::default();
            for pair in points.windows(2) {
                let (a, b) = (pair[0], pair[1]);
                let base = mesh.vertices.len() as u32;
                mesh.colored_vertex(a, fill);
                mesh.colored_vertex(b, fill);
                mesh.colored_vertex(Pos2::new(b.x, rect.bottom() - 1.0), fill);
                mesh.colored_vertex(Pos2::new(a.x, rect.bottom() - 1.0), fill);
                mesh.add_triangle(base, base + 1, base + 2);
                mesh.add_triangle(base, base + 2, base + 3);
            }
            painter.add(egui::Shape::mesh(mesh));
            painter.add(egui::Shape::line(points, Stroke::new(2.0_f32, color)));
        }
    }
}

fn rate_readout(ui: &mut Ui, label: &str, bps: f64, color: Color32) {
    ui.vertical(|ui| {
        ui.label(RichText::new(label).small().color(color));
        ui.label(
            RichText::new(format_rate(bps))
                .strong()
                .size(20.0)
                .color(color),
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_aggregates_roles_and_keeps_history_bounded() {
        let mut view = TrafficView::default();
        view.on_sample(
            TrafficSnapshot {
                up_bytes: 100,
                down_bytes: 200,
            },
            TrafficSnapshot {
                up_bytes: 300,
                down_bytes: 400,
            },
        );
        assert_eq!(
            view.totals(),
            TrafficSnapshot {
                up_bytes: 400,
                down_bytes: 600
            }
        );
        for i in 0..(DEFAULT_HISTORY_CAP + 50) {
            view.on_sample(
                TrafficSnapshot {
                    up_bytes: 100 + i as u64,
                    down_bytes: 200,
                },
                TrafficSnapshot::default(),
            );
        }
        assert!(view.history.samples().len() <= DEFAULT_HISTORY_CAP);
    }
}
