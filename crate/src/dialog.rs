use eframe::egui::text::LayoutJob;
use eframe::egui::{
    self, Align, Button, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId,
    Frame, Key, Layout, Margin, RichText, ScrollArea, Stroke, TextEdit, TextFormat, TextWrapMode,
    Vec2, ViewportBuilder, ViewportCommand, Visuals,
};
use std::fs;
use std::sync::Arc;
use zeroize::Zeroizing;

const MIN_PASSPHRASE_LEN: usize = 4;

pub enum DialogOutcome<T> {
    Approved(T),
    DismissedWithComment(String),
    Cancelled,
}

pub enum ApprovalKind {
    HttpRequest {
        method: String,
        host: String,
        url: String,
        rejection_reason: String,
        headers_text: String,
        payload_text: String,
        payload_bytes: usize,
    },
    CliCommand {
        command_line: String,
        working_dir: String,
        env_var: String,
    },
}

pub struct ApprovalDialogMeta {
    pub service: String,
    pub provider_label: String,
    pub summary: Option<String>,
    pub risk: Option<String>,
    pub kind: ApprovalKind,
}

// ---------------------------------------------------------------------------
// nkv843.dev — Poppy & Courtyard Sky (OKLCH exact parity with @portfolio/ui)
// ---------------------------------------------------------------------------

fn linear_to_srgb(x: f32) -> u8 {
    let clamped = x.clamp(0.0, 1.0);
    let encoded = if clamped <= 0.003_130_8 {
        12.92 * clamped
    } else {
        1.055 * clamped.powf(1.0 / 2.4) - 0.055
    };
    (encoded * 255.0).round().clamp(0.0, 255.0) as u8
}

fn oklch(l: f32, c: f32, h_deg: f32) -> Color32 {
    let h = h_deg.to_radians();
    let a = c * h.cos();
    let b = c * h.sin();

    let l_ = l + 0.396_337_78 * a + 0.215_803_76 * b;
    let m_ = l - 0.105_561_346 * a - 0.063_854_17 * b;
    let s_ = l - 0.089_484_18 * a - 1.291_485_5 * b;

    let l3 = l_ * l_ * l_;
    let m3 = m_ * m_ * m_;
    let s3 = s_ * s_ * s_;

    let r_lin = 4.076_741_7 * l3 - 3.307_711_6 * m3 + 0.230_969_93 * s3;
    let g_lin = -1.268_438 * l3 + 2.609_757_4 * m3 - 0.341_319_4 * s3;
    let b_lin = -0.004_196_086_3 * l3 - 0.703_418_6 * m3 + 1.707_614_7 * s3;

    Color32::from_rgb(
        linear_to_srgb(r_lin),
        linear_to_srgb(g_lin),
        linear_to_srgb(b_lin),
    )
}

fn blend(fg: Color32, bg: Color32, alpha: f32) -> Color32 {
    let inv = 1.0 - alpha;
    Color32::from_rgb(
        (fg.r() as f32 * alpha + bg.r() as f32 * inv).round() as u8,
        (fg.g() as f32 * alpha + bg.g() as f32 * inv).round() as u8,
        (fg.b() as f32 * alpha + bg.b() as f32 * inv).round() as u8,
    )
}

#[derive(Clone, Copy)]
struct Palette {
    is_light: bool,
    background: Color32,
    surface: Color32,
    code_bg: Color32,
    input_bg: Color32,
    foreground: Color32,
    muted: Color32,
    muted_foreground: Color32,
    primary: Color32,
    primary_foreground: Color32,
    info: Color32,
    accent: Color32,
    accent_foreground: Color32,
    success: Color32,
    success_bg: Color32,
    warning: Color32,
    warning_bg: Color32,
    warning_border: Color32,
    destructive: Color32,
    destructive_foreground: Color32,
    destructive_bg: Color32,
    destructive_border: Color32,
    border: Color32,
    input_border: Color32,
    json_key: Color32,
    json_string: Color32,
    json_number: Color32,
    json_bool: Color32,
    json_punct: Color32,
}

impl Palette {
    fn light() -> Self {
        let background = oklch(0.985, 0.006, 85.0);
        let surface = oklch(0.996, 0.003, 85.0);
        let muted = oklch(0.955, 0.008, 85.0);
        let foreground = oklch(0.21, 0.01, 265.0);
        let muted_foreground = oklch(0.475, 0.012, 265.0);
        let primary = oklch(0.575, 0.185, 32.0);
        let primary_foreground = oklch(0.99, 0.004, 80.0);
        let info = oklch(0.52, 0.18, 262.0);
        let accent = oklch(0.925, 0.036, 260.0);
        let accent_foreground = oklch(0.37, 0.14, 262.0);
        let success = oklch(0.50, 0.145, 122.0);
        let warning = oklch(0.48, 0.13, 68.0);
        let warning_raw = oklch(0.75, 0.16, 75.0);
        let destructive = oklch(0.54, 0.21, 25.0);
        let destructive_foreground = oklch(0.99, 0.004, 80.0);
        let border = oklch(0.89, 0.009, 85.0);
        let input_border = oklch(0.84, 0.01, 85.0);

        Self {
            is_light: true,
            background,
            surface,
            code_bg: muted,
            input_bg: surface,
            foreground,
            muted,
            muted_foreground,
            primary,
            primary_foreground,
            info,
            accent,
            accent_foreground,
            success,
            success_bg: blend(oklch(0.62, 0.145, 122.0), background, 0.14),
            warning,
            warning_bg: blend(warning_raw, background, 0.14),
            warning_border: blend(warning_raw, border, 0.55),
            destructive,
            destructive_foreground,
            destructive_bg: blend(destructive, background, 0.09),
            destructive_border: blend(destructive, border, 0.45),
            border,
            input_border,
            json_key: info,
            json_string: oklch(0.45, 0.135, 130.0),
            json_number: oklch(0.50, 0.15, 58.0),
            json_bool: primary,
            json_punct: muted_foreground,
        }
    }

    fn dark() -> Self {
        let background = oklch(0.145, 0.006, 255.0);
        let surface = oklch(0.195, 0.008, 255.0);
        let muted = oklch(0.235, 0.009, 255.0);
        let foreground = oklch(0.95, 0.006, 85.0);
        let muted_foreground = oklch(0.69, 0.014, 260.0);
        let primary = oklch(0.68, 0.175, 32.0);
        let primary_foreground = oklch(0.16, 0.03, 30.0);
        let info = oklch(0.70, 0.145, 260.0);
        let accent = oklch(0.29, 0.05, 262.0);
        let accent_foreground = oklch(0.85, 0.08, 260.0);
        let success = oklch(0.76, 0.155, 120.0);
        let warning = oklch(0.80, 0.15, 78.0);
        let destructive = oklch(0.67, 0.19, 24.0);
        let destructive_foreground = oklch(0.97, 0.004, 80.0);
        let border = blend(foreground, background, 0.13);
        let input_border = blend(foreground, background, 0.18);

        Self {
            is_light: false,
            background,
            surface,
            code_bg: oklch(0.118, 0.006, 255.0),
            input_bg: surface,
            foreground,
            muted,
            muted_foreground,
            primary,
            primary_foreground,
            info,
            accent,
            accent_foreground,
            success,
            success_bg: blend(success, background, 0.16),
            warning,
            warning_bg: blend(warning, background, 0.14),
            warning_border: blend(warning, background, 0.36),
            destructive,
            destructive_foreground,
            destructive_bg: blend(destructive, background, 0.15),
            destructive_border: blend(destructive, background, 0.42),
            border,
            input_border,
            json_key: info,
            json_string: success,
            json_number: warning,
            json_bool: primary,
            json_punct: muted_foreground,
        }
    }

    fn for_mode(is_light: bool) -> Self {
        if is_light {
            Self::light()
        } else {
            Self::dark()
        }
    }
}

// ---------------------------------------------------------------------------
// Native Windows Helpers (Clipboard & System Light/Dark Detection)
// ---------------------------------------------------------------------------

fn detect_system_light_mode() -> bool {
    use windows::core::w;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};

    let mut value: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut value as *mut u32).cast()),
            Some(&mut size),
        )
    };
    if status.is_ok() {
        value != 0
    } else {
        false
    }
}

fn resolve_is_light(ctx: &egui::Context) -> bool {
    match ctx.system_theme() {
        Some(egui::Theme::Light) => true,
        Some(egui::Theme::Dark) => false,
        None => detect_system_light_mode(),
    }
}

fn copy_to_clipboard(text: &str) -> Result<(), String> {
    use windows::Win32::Foundation::{GlobalFree, HANDLE};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

    const CF_UNICODETEXT: u32 = 13;

    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    unsafe {
        OpenClipboard(None).map_err(|e| format!("OpenClipboard failed: {e}"))?;
        if let Err(e) = EmptyClipboard() {
            let _ = CloseClipboard();
            return Err(format!("EmptyClipboard failed: {e}"));
        }

        let hmem = match GlobalAlloc(GMEM_MOVEABLE, byte_len) {
            Ok(h) => h,
            Err(e) => {
                let _ = CloseClipboard();
                return Err(format!("GlobalAlloc failed: {e}"));
            }
        };

        let ptr = GlobalLock(hmem);
        if ptr.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err("GlobalLock returned null.".to_string());
        }

        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr as *mut u16, wide.len());
        let _ = GlobalUnlock(hmem);

        if let Err(e) = SetClipboardData(CF_UNICODETEXT, HANDLE(hmem.0)) {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err(format!("SetClipboardData failed: {e}"));
        }

        let _ = CloseClipboard();
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Fonts, Visuals & Reusable Editorial Primitives
// ---------------------------------------------------------------------------

fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let sans_candidates = [
        r"C:\Windows\Fonts\SegUIVar.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
    ];
    for candidate in sans_candidates {
        if let Ok(bytes) = fs::read(candidate) {
            fonts
                .font_data
                .insert("win_sans".to_owned(), Arc::new(FontData::from_owned(bytes)));
            if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
                list.insert(0, "win_sans".to_owned());
            }
            break;
        }
    }

    let mono_candidates = [
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\consola.ttf",
    ];
    for candidate in mono_candidates {
        if let Ok(bytes) = fs::read(candidate) {
            fonts
                .font_data
                .insert("win_mono".to_owned(), Arc::new(FontData::from_owned(bytes)));
            if let Some(list) = fonts.families.get_mut(&FontFamily::Monospace) {
                list.insert(0, "win_mono".to_owned());
            }
            break;
        }
    }

    ctx.set_fonts(fonts);
}

fn apply_palette(ctx: &egui::Context, p: Palette) {
    let mut visuals = if p.is_light {
        Visuals::light()
    } else {
        Visuals::dark()
    };

    visuals.panel_fill = p.background;
    visuals.window_fill = p.background;
    visuals.extreme_bg_color = p.input_bg;
    visuals.faint_bg_color = p.surface;
    visuals.override_text_color = Some(p.foreground);
    visuals.selection.bg_fill = p.accent;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.info);

    let radius = CornerRadius::same(8);

    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.foreground);
    visuals.widgets.noninteractive.corner_radius = radius;

    visuals.widgets.inactive.bg_fill = p.surface;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.input_border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.foreground);
    visuals.widgets.inactive.corner_radius = radius;

    visuals.widgets.hovered.bg_fill = p.accent;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.info);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.foreground);
    visuals.widgets.hovered.corner_radius = radius;

    visuals.widgets.active.bg_fill = p.accent;
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, p.info);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.foreground);
    visuals.widgets.active.corner_radius = radius;

    ctx.set_visuals(visuals);
    ctx.set_theme(if p.is_light {
        egui::Theme::Light
    } else {
        egui::Theme::Dark
    });

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(14.0, 7.0);
    style.spacing.scroll.bar_width = 7.0;
    ctx.set_style(style);
}

fn hairline_divider(ui: &mut egui::Ui, p: Palette) {
    ui.add_space(6.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.border);
    ui.add_space(6.0);
}

fn code_surface(p: Palette) -> Frame {
    Frame::new()
        .fill(p.code_bg)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 9))
}

fn tag(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32, border: Color32) {
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).strong().size(12.0));
        });
}

fn method_colors(method: &str, p: Palette) -> (Color32, Color32, Color32) {
    match method {
        "GET" | "HEAD" => (p.success, p.success_bg, blend(p.success, p.border, 0.45)),
        "POST" => (p.warning, p.warning_bg, p.warning_border),
        "PUT" | "PATCH" => (p.accent_foreground, p.accent, blend(p.info, p.border, 0.45)),
        "DELETE" => (p.destructive, p.destructive_bg, p.destructive_border),
        _ => (p.accent_foreground, p.accent, p.border),
    }
}

fn field_label(ui: &mut egui::Ui, text: &str, p: Palette) {
    ui.label(RichText::new(text).color(p.muted_foreground).size(12.5).strong());
}

fn link_action(ui: &mut egui::Ui, text: &str, color: Color32) -> egui::Response {
    ui.add(
        Button::new(RichText::new(text).color(color).size(12.0))
            .frame(false)
            .min_size(Vec2::new(0.0, 20.0)),
    )
}

fn format_bytes(n: usize) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.2} MB", n as f64 / (1024.0 * 1024.0))
    }
}

fn primary_button<'a>(text: &'a str, destructive: bool, p: Palette) -> Button<'a> {
    let (fill, fg) = if destructive {
        (p.destructive, p.destructive_foreground)
    } else {
        (p.primary, p.primary_foreground)
    };
    Button::new(RichText::new(text).color(fg).strong().size(13.0))
        .fill(fill)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(8))
        .min_size(Vec2::new(124.0, 34.0))
}

fn secondary_button<'a>(text: &'a str, p: Palette) -> Button<'a> {
    Button::new(RichText::new(text).color(p.foreground).size(13.0))
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.input_border))
        .corner_radius(CornerRadius::same(8))
        .min_size(Vec2::new(88.0, 34.0))
}

fn error_banner(ui: &mut egui::Ui, msg: &str, p: Palette) {
    if msg.is_empty() {
        return;
    }
    Frame::new()
        .fill(p.destructive_bg)
        .stroke(Stroke::new(1.0_f32, p.destructive_border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(msg).color(p.destructive).size(12.5));
        });
}

fn password_input(
    ui: &mut egui::Ui,
    buf: &mut Zeroizing<String>,
    hint: &str,
    p: Palette,
) -> egui::Response {
    ui.add_sized(
        [ui.available_width(), 36.0],
        TextEdit::singleline(&mut **buf)
            .password(true)
            .hint_text(RichText::new(hint).color(p.muted_foreground))
            .font(FontId::proportional(13.5))
            .margin(Margin::symmetric(10, 8)),
    )
}

/// Lightweight JSON syntax highlighter producing an egui `LayoutJob`.
fn highlight_json_job(text: &str, p: Palette) -> LayoutJob {
    let mut job = LayoutJob::default();
    let font = FontId::monospace(12.5);
    let append = |job: &mut LayoutJob, slice: &str, color: Color32| {
        if !slice.is_empty() {
            job.append(
                slice,
                0.0,
                TextFormat {
                    font_id: font.clone(),
                    color,
                    ..Default::default()
                },
            );
        }
    };

    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b == b'"' {
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < len {
                if escaped {
                    escaped = false;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            let mut j = i;
            while j < len && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            let color = if j < len && bytes[j] == b':' {
                p.json_key
            } else {
                p.json_string
            };
            append(&mut job, &text[start..i], color);
        } else if b == b'-' || b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_digit()
                    || matches!(bytes[i], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                i += 1;
            }
            append(&mut job, &text[start..i], p.json_number);
        } else if text[i..].starts_with("true") {
            append(&mut job, "true", p.json_bool);
            i += 4;
        } else if text[i..].starts_with("false") {
            append(&mut job, "false", p.json_bool);
            i += 5;
        } else if text[i..].starts_with("null") {
            append(&mut job, "null", p.json_bool);
            i += 4;
        } else if matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',') {
            append(&mut job, &text[i..i + 1], p.json_punct);
            i += 1;
        } else {
            let start = i;
            let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
            i += ch_len;
            while i < len
                && !matches!(
                    bytes[i],
                    b'"' | b'{' | b'}' | b'[' | b']' | b':' | b',' | b'-'
                )
                && !bytes[i].is_ascii_digit()
                && !text[i..].starts_with("true")
                && !text[i..].starts_with("false")
                && !text[i..].starts_with("null")
            {
                let next_len = text[i..].chars().next().map_or(1, char::len_utf8);
                i += next_len;
            }
            append(&mut job, &text[start..i], p.foreground);
        }
    }

    job
}

fn render_agent_note(ui: &mut egui::Ui, summary: Option<&str>, risk: Option<&str>, p: Palette) {
    let summary_text = summary.map(str::trim).filter(|s| !s.is_empty());
    let risk_text = risk.map(str::trim).filter(|s| !s.is_empty());

    if summary_text.is_none() && risk_text.is_none() {
        return;
    }

    ui.horizontal(|ui| {
        field_label(ui, "Agent note", p);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new("Self-reported, verify against the request below")
                    .color(p.muted_foreground)
                    .size(11.5),
            );
        });
    });

    if let Some(text) = summary_text {
        ui.add_space(3.0);
        ui.add(
            egui::Label::new(RichText::new(text).color(p.foreground).size(13.5))
                .selectable(true)
                .wrap(),
        );
    }

    if let Some(risk_msg) = risk_text {
        ui.add_space(8.0);
        Frame::new()
            .fill(p.destructive_bg)
            .stroke(Stroke::new(1.0_f32, p.destructive_border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Potential risks")
                        .color(p.destructive)
                        .strong()
                        .size(12.0),
                );
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(RichText::new(risk_msg).color(p.foreground).size(12.5))
                        .selectable(true)
                        .wrap(),
                );
            });
    }

    hairline_divider(ui, p);
}

fn make_native_options(width: f32, height: f32, min_w: f32, min_h: f32) -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_inner_size([width, height])
            .with_min_inner_size([min_w, min_h])
            .with_always_on_top()
            .with_resizable(true),
        centered: true,
        persist_window: false,
        ..Default::default()
    }
}

/// Helper to run `eframe::run_native` with non-`'static` stack-borrowed `eframe::App`s
/// safely, since `run_native` is strictly synchronous on Windows and drops the app before return.
fn run_scoped_native<'a, A, F>(
    title: &str,
    options: eframe::NativeOptions,
    creator: F,
) -> Result<(), String>
where
    A: eframe::App + 'a,
    F: FnOnce(&eframe::CreationContext<'_>) -> A + 'a,
{
    let boxed_creator: Box<dyn FnOnce(&eframe::CreationContext<'_>) -> Box<dyn eframe::App + 'a> + 'a> =
        Box::new(move |cc| Box::new(creator(cc)));

    // SAFETY: `eframe::run_native` executes the event loop synchronously and drops the
    // `Box<dyn eframe::App>` before returning to this function, so `'a` strictly outlives
    // the app instance.
    let static_creator: Box<
        dyn FnOnce(&eframe::CreationContext<'_>) -> Box<dyn eframe::App + 'static> + 'static,
    > = unsafe { std::mem::transmute(boxed_creator) };

    eframe::run_native(title, options, Box::new(move |cc| Ok(static_creator(cc))))
        .map_err(|err| format!("Failed to open native UI dialog: {err}"))
}

// ---------------------------------------------------------------------------
// 1. Unified Approval Dialog (req / cli)
// ---------------------------------------------------------------------------

enum InternalOutcome<T> {
    Approved(T),
    Dismissed(String),
}

struct ApprovalApp<'a, T, F>
where
    F: FnMut(Zeroizing<String>) -> Result<T, String>,
{
    meta: &'a ApprovalDialogMeta,
    verify: F,
    palette: Palette,
    passphrase: Zeroizing<String>,
    dismiss_comment: String,
    error_msg: String,
    wrap_payload: bool,
    copied_target: Option<&'static str>,
    focused_once: bool,
    refocus_pw: bool,
    payload_job: Option<(bool, LayoutJob)>,
    result_slot: &'a mut Option<InternalOutcome<T>>,
}

impl<'a, T, F> eframe::App for ApprovalApp<'a, T, F>
where
    F: FnMut(Zeroizing<String>) -> Result<T, String>,
{
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let sys_light = resolve_is_light(ctx);
        if sys_light != self.palette.is_light {
            self.palette = Palette::for_mode(sys_light);
            apply_palette(ctx, self.palette);
            self.payload_job = None;
        }
        let p = self.palette;

        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.passphrase.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        let enter_pressed = ctx.input(|i| i.key_pressed(Key::Enter));
        let mut submit_approve = false;
        let mut submit_dismiss_note = false;
        let mut cancel_clicked = false;
        let mut comment_has_focus = false;

        let (is_delete, ok_label) = match &self.meta.kind {
            ApprovalKind::HttpRequest { method, .. } => (method == "DELETE", "Approve & send"),
            ApprovalKind::CliCommand { .. } => (false, "Approve & run"),
        };

        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.background).inner_margin(Margin::symmetric(22, 18)))
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .id_salt("approval_main_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        match &self.meta.kind {
                            ApprovalKind::HttpRequest {
                                method,
                                host,
                                url,
                                rejection_reason,
                                headers_text,
                                payload_text,
                                payload_bytes,
                            } => {
                                // Header row: Provider + Method tag + Host
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(&self.meta.provider_label)
                                            .color(p.foreground)
                                            .strong()
                                            .size(17.0),
                                    );
                                    let (mfg, mbg, mborder) = method_colors(method, p);
                                    tag(ui, method, mfg, mbg, mborder);
                                    ui.label(
                                        RichText::new(host)
                                            .color(p.info)
                                            .monospace()
                                            .strong()
                                            .size(13.5),
                                    );
                                });

                                hairline_divider(ui, p);

                                render_agent_note(
                                    ui,
                                    self.meta.summary.as_deref(),
                                    self.meta.risk.as_deref(),
                                    p,
                                );

                                // Target URL
                                ui.horizontal(|ui| {
                                    field_label(ui, "Target URL", p);
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let is_copied = self.copied_target == Some("url");
                                        let label = if is_copied { "Copied" } else { "Copy URL" };
                                        let color = if is_copied { p.success } else { p.info };
                                        if link_action(ui, label, color).clicked() {
                                            if copy_to_clipboard(url).is_ok() {
                                                self.copied_target = Some("url");
                                            }
                                        }
                                    });
                                });
                                ui.add_space(3.0);
                                code_surface(p).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(url)
                                                .monospace()
                                                .size(12.5)
                                                .color(p.info),
                                        )
                                        .selectable(true)
                                        .wrap(),
                                    );
                                });

                                ui.add_space(10.0);

                                // Why elevation is needed
                                field_label(ui, "Why elevation is needed", p);
                                ui.add_space(3.0);
                                Frame::new()
                                    .fill(p.warning_bg)
                                    .stroke(Stroke::new(1.0_f32, p.warning_border))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(Margin::symmetric(12, 8))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(rejection_reason)
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(p.warning),
                                            )
                                            .selectable(true)
                                            .wrap(),
                                        );
                                    });

                                hairline_divider(ui, p);

                                // Headers (open editorial grid, no heavy box)
                                field_label(ui, "Headers (secrets redacted)", p);
                                ui.add_space(4.0);
                                egui::Grid::new("headers_grid")
                                    .num_columns(2)
                                    .spacing([16.0, 4.0])
                                    .show(ui, |ui| {
                                        for line in headers_text.lines() {
                                            if let Some((k, v)) = line.split_once(':') {
                                                ui.label(
                                                    RichText::new(k.trim())
                                                        .monospace()
                                                        .size(12.0)
                                                        .color(p.muted_foreground),
                                                );
                                                let val = v.trim();
                                                if val == "[REDACTED]" {
                                                    ui.label(
                                                        RichText::new("[REDACTED]")
                                                            .monospace()
                                                            .italics()
                                                            .size(12.0)
                                                            .color(p.destructive),
                                                    );
                                                } else {
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(val)
                                                                .monospace()
                                                                .size(12.0)
                                                                .color(p.foreground),
                                                        )
                                                        .selectable(true)
                                                        .wrap(),
                                                    );
                                                }
                                                ui.end_row();
                                            }
                                        }
                                    });

                                hairline_divider(ui, p);

                                // Payload (pretty-printed, syntax-highlighted JSON)
                                ui.horizontal(|ui| {
                                    field_label(ui, "Payload", p);
                                    ui.label(
                                        RichText::new(format_bytes(*payload_bytes))
                                            .color(p.muted_foreground)
                                            .size(12.0),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let is_copied = self.copied_target == Some("payload");
                                        let copy_lbl = if is_copied { "Copied" } else { "Copy" };
                                        let copy_col = if is_copied { p.success } else { p.info };
                                        if link_action(ui, copy_lbl, copy_col).clicked() {
                                            if copy_to_clipboard(payload_text).is_ok() {
                                                self.copied_target = Some("payload");
                                            }
                                        }
                                        ui.add_space(6.0);
                                        let wrap_lbl = if self.wrap_payload {
                                            "Wrap: on"
                                        } else {
                                            "Wrap: off"
                                        };
                                        if link_action(ui, wrap_lbl, p.muted_foreground).clicked() {
                                            self.wrap_payload = !self.wrap_payload;
                                        }
                                    });
                                });
                                ui.add_space(4.0);
                                code_surface(p).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ScrollArea::horizontal()
                                        .id_salt("payload_hscroll")
                                        .auto_shrink([false, true])
                                        .show(ui, |ui| {
                                            let needs_rebuild = match &self.payload_job {
                                                Some((built_light, _)) => *built_light != p.is_light,
                                                None => true,
                                            };
                                            if needs_rebuild {
                                                self.payload_job = Some((
                                                    p.is_light,
                                                    highlight_json_job(payload_text, p),
                                                ));
                                            }
                                            let job = self.payload_job.as_ref().unwrap().1.clone();
                                            let wrap_mode = if self.wrap_payload {
                                                TextWrapMode::Wrap
                                            } else {
                                                TextWrapMode::Extend
                                            };
                                            ui.add(
                                                egui::Label::new(job)
                                                    .selectable(true)
                                                    .wrap_mode(wrap_mode),
                                            );
                                        });
                                });
                            }
                            ApprovalKind::CliCommand {
                                command_line,
                                working_dir,
                                env_var,
                            } => {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(&self.meta.provider_label)
                                            .color(p.foreground)
                                            .strong()
                                            .size(17.0),
                                    );
                                    tag(ui, "CLI", p.warning, p.warning_bg, p.warning_border);
                                    ui.label(
                                        RichText::new(format!("injects {env_var}"))
                                            .monospace()
                                            .size(12.5)
                                            .color(p.info),
                                    );
                                });

                                hairline_divider(ui, p);

                                render_agent_note(
                                    ui,
                                    self.meta.summary.as_deref(),
                                    self.meta.risk.as_deref(),
                                    p,
                                );

                                field_label(ui, "Working directory", p);
                                ui.add_space(2.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(working_dir)
                                            .monospace()
                                            .size(12.5)
                                            .color(p.info),
                                    )
                                    .selectable(true)
                                    .wrap(),
                                );

                                ui.add_space(10.0);

                                ui.horizontal(|ui| {
                                    field_label(ui, "Command", p);
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let is_copied = self.copied_target == Some("cmd");
                                        let copy_lbl = if is_copied { "Copied" } else { "Copy" };
                                        let copy_col = if is_copied { p.success } else { p.info };
                                        if link_action(ui, copy_lbl, copy_col).clicked() {
                                            if copy_to_clipboard(command_line).is_ok() {
                                                self.copied_target = Some("cmd");
                                            }
                                        }
                                    });
                                });
                                ui.add_space(3.0);
                                code_surface(p).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(command_line)
                                                .monospace()
                                                .size(13.0)
                                                .color(p.foreground),
                                        )
                                        .selectable(true)
                                        .wrap(),
                                    );
                                });
                            }
                        }

                        hairline_divider(ui, p);

                        // Approve with Passphrase / PIN
                        ui.horizontal(|ui| {
                            field_label(ui, "Passphrase or PIN", p);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new("Enter to approve, Esc to cancel")
                                        .color(p.muted_foreground)
                                        .size(11.5),
                                );
                            });
                        });
                        ui.add_space(4.0);
                        let pw_resp = password_input(
                            ui,
                            &mut self.passphrase,
                            "Enter vault passphrase or PIN...",
                            p,
                        );
                        if !self.focused_once || self.refocus_pw {
                            pw_resp.request_focus();
                            self.focused_once = true;
                            self.refocus_pw = false;
                        }

                        if !self.error_msg.is_empty() {
                            ui.add_space(6.0);
                            error_banner(ui, &self.error_msg, p);
                        }

                        ui.add_space(10.0);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.add(primary_button(ok_label, is_delete, p)).clicked() {
                                submit_approve = true;
                            }
                            if ui.add(secondary_button("Cancel", p)).clicked() {
                                cancel_clicked = true;
                            }
                        });

                        hairline_divider(ui, p);

                        // Dismiss with comment straight to the agent
                        ui.horizontal(|ui| {
                            field_label(ui, "Dismiss with a note to the agent", p);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new("Sends your feedback without running the request")
                                        .color(p.muted_foreground)
                                        .size(11.5),
                                );
                            });
                        });
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            let btn_width = 136.0;
                            let input_width = (ui.available_width() - btn_width - 8.0).max(160.0);
                            let comment_resp = ui.add_sized(
                                [input_width, 34.0],
                                TextEdit::singleline(&mut self.dismiss_comment)
                                    .hint_text(
                                        RichText::new("Tell the agent what to change instead...")
                                            .color(p.muted_foreground),
                                    )
                                    .font(FontId::proportional(13.0))
                                    .margin(Margin::symmetric(10, 7)),
                            );
                            comment_has_focus = comment_resp.has_focus();

                            let can_dismiss = !self.dismiss_comment.trim().is_empty();
                            let dismiss_btn = ui.add_enabled(
                                can_dismiss,
                                Button::new(
                                    RichText::new("Dismiss with note")
                                        .color(if can_dismiss {
                                            p.accent_foreground
                                        } else {
                                            p.muted_foreground
                                        })
                                        .size(12.5),
                                )
                                .fill(if can_dismiss { p.accent } else { p.muted })
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .corner_radius(CornerRadius::same(8))
                                .min_size(Vec2::new(btn_width, 34.0)),
                            );
                            if dismiss_btn.clicked() {
                                submit_dismiss_note = true;
                            }
                        });

                        ui.add_space(8.0);
                    });
            });

        if cancel_clicked {
            self.passphrase.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        if enter_pressed && comment_has_focus {
            if !self.dismiss_comment.trim().is_empty() {
                submit_dismiss_note = true;
            }
        } else if enter_pressed {
            submit_approve = true;
        }

        if submit_dismiss_note {
            let trimmed = self.dismiss_comment.trim().to_string();
            if !trimmed.is_empty() {
                *self.result_slot = Some(InternalOutcome::Dismissed(trimmed));
                self.passphrase.clear();
                ctx.send_viewport_cmd(ViewportCommand::Close);
                return;
            }
        }

        if submit_approve {
            if self.passphrase.is_empty() {
                self.error_msg = "Enter your vault passphrase or PIN.".to_string();
                self.refocus_pw = true;
                return;
            }
            let attempt = Zeroizing::new(self.passphrase.as_str().to_string());
            match (self.verify)(attempt) {
                Ok(val) => {
                    *self.result_slot = Some(InternalOutcome::Approved(val));
                    self.passphrase.clear();
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                Err(msg) => {
                    self.error_msg = msg;
                    self.passphrase.clear();
                    self.refocus_pw = true;
                }
            }
        }
    }
}

pub fn show_approval_dialog<T, F>(
    meta: &ApprovalDialogMeta,
    verify: F,
) -> Result<DialogOutcome<T>, String>
where
    F: FnMut(Zeroizing<String>) -> Result<T, String>,
{
    let (title, w, h, min_w, min_h) = match &meta.kind {
        ApprovalKind::HttpRequest { .. } => (
            format!("api-gate: {}", meta.service),
            760.0,
            760.0,
            560.0,
            480.0,
        ),
        ApprovalKind::CliCommand { .. } => (
            format!("api-gate: {}", meta.service),
            660.0,
            500.0,
            500.0,
            340.0,
        ),
    };

    let mut output: Option<InternalOutcome<T>> = None;
    let options = make_native_options(w, h, min_w, min_h);

    let res = {
        let initial_light = detect_system_light_mode();
        let mut app_opt = Some(ApprovalApp {
            meta,
            verify,
            palette: Palette::for_mode(initial_light),
            passphrase: Zeroizing::new(String::new()),
            dismiss_comment: String::new(),
            error_msg: String::new(),
            wrap_payload: true,
            copied_target: None,
            focused_once: false,
            refocus_pw: false,
            payload_job: None,
            result_slot: &mut output,
        });

        run_scoped_native(&title, options, move |cc| {
            configure_fonts(&cc.egui_ctx);
            let is_light = resolve_is_light(&cc.egui_ctx);
            let pal = Palette::for_mode(is_light);
            apply_palette(&cc.egui_ctx, pal);
            let mut app = app_opt.take().expect("creator called once");
            app.palette = pal;
            app
        })
    };

    res?;

    match output {
        Some(InternalOutcome::Approved(val)) => Ok(DialogOutcome::Approved(val)),
        Some(InternalOutcome::Dismissed(comment)) => {
            Ok(DialogOutcome::DismissedWithComment(comment))
        }
        None => Ok(DialogOutcome::Cancelled),
    }
}

// ---------------------------------------------------------------------------
// 2. Init Dialog
// ---------------------------------------------------------------------------

struct InitApp<'a> {
    palette: Palette,
    pw1: Zeroizing<String>,
    pw2: Zeroizing<String>,
    error_msg: String,
    focused_once: bool,
    result_slot: &'a mut Option<Zeroizing<String>>,
}

impl<'a> eframe::App for InitApp<'a> {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let sys_light = resolve_is_light(ctx);
        if sys_light != self.palette.is_light {
            self.palette = Palette::for_mode(sys_light);
            apply_palette(ctx, self.palette);
        }
        let p = self.palette;

        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.pw1.clear();
            self.pw2.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let enter_pressed = ctx.input(|i| i.key_pressed(Key::Enter));
        let mut submit = false;
        let mut cancel = false;

        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.background).inner_margin(Margin::same(22)))
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Initialize encrypted vault")
                        .strong()
                        .size(17.0)
                        .color(p.foreground),
                );
                ui.label(
                    RichText::new("Argon2id passphrase wrapped with Windows DPAPI")
                        .size(12.5)
                        .color(p.muted_foreground),
                );
                hairline_divider(ui, p);

                field_label(ui, "Choose passphrase or PIN", p);
                ui.add_space(3.0);
                let r1 = password_input(ui, &mut self.pw1, "Minimum 4 characters...", p);
                if !self.focused_once {
                    r1.request_focus();
                    self.focused_once = true;
                }
                ui.add_space(10.0);

                field_label(ui, "Confirm passphrase or PIN", p);
                ui.add_space(3.0);
                password_input(ui, &mut self.pw2, "Re-enter passphrase or PIN...", p);

                if !self.error_msg.is_empty() {
                    ui.add_space(8.0);
                    error_banner(ui, &self.error_msg, p);
                }

                ui.add_space(14.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button("Initialize vault", false, p)).clicked() {
                        submit = true;
                    }
                    if ui.add(secondary_button("Cancel", p)).clicked() {
                        cancel = true;
                    }
                });
            });

        if cancel {
            self.pw1.clear();
            self.pw2.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        if submit || enter_pressed {
            if self.pw1.len() < MIN_PASSPHRASE_LEN {
                self.error_msg = format!(
                    "Passphrase or PIN must be at least {MIN_PASSPHRASE_LEN} characters."
                );
                return;
            }
            if self.pw1.as_str() != self.pw2.as_str() {
                self.error_msg = "Passphrases do not match.".to_string();
                self.pw2.clear();
                return;
            }
            *self.result_slot = Some(Zeroizing::new(self.pw1.as_str().to_string()));
            self.pw1.clear();
            self.pw2.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }
}

pub fn show_init_dialog() -> Result<DialogOutcome<Zeroizing<String>>, String> {
    let mut chosen: Option<Zeroizing<String>> = None;
    let options = make_native_options(480.0, 305.0, 420.0, 280.0);

    {
        let mut app_opt = Some(InitApp {
            palette: Palette::for_mode(detect_system_light_mode()),
            pw1: Zeroizing::new(String::new()),
            pw2: Zeroizing::new(String::new()),
            error_msg: String::new(),
            focused_once: false,
            result_slot: &mut chosen,
        });
        run_scoped_native("api-gate: initialize vault", options, move |cc| {
            configure_fonts(&cc.egui_ctx);
            let pal = Palette::for_mode(resolve_is_light(&cc.egui_ctx));
            apply_palette(&cc.egui_ctx, pal);
            let mut app = app_opt.take().expect("creator called once");
            app.palette = pal;
            app
        })?;
    }

    if let Some(pw) = chosen {
        Ok(DialogOutcome::Approved(pw))
    } else {
        Ok(DialogOutcome::Cancelled)
    }
}

// ---------------------------------------------------------------------------
// 3. Set Token Dialog
// ---------------------------------------------------------------------------

struct SetTokenApp<'a, F>
where
    F: FnMut(Zeroizing<String>, Zeroizing<String>) -> Result<(), String>,
{
    service: &'a str,
    provider_label: &'a str,
    vault_exists: bool,
    on_save: F,
    palette: Palette,
    token: Zeroizing<String>,
    pw1: Zeroizing<String>,
    pw2: Zeroizing<String>,
    error_msg: String,
    focused_once: bool,
    refocus_pw: bool,
    saved_slot: &'a mut bool,
}

impl<'a, F> eframe::App for SetTokenApp<'a, F>
where
    F: FnMut(Zeroizing<String>, Zeroizing<String>) -> Result<(), String>,
{
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let sys_light = resolve_is_light(ctx);
        if sys_light != self.palette.is_light {
            self.palette = Palette::for_mode(sys_light);
            apply_palette(ctx, self.palette);
        }
        let p = self.palette;

        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.token.clear();
            self.pw1.clear();
            self.pw2.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let enter_pressed = ctx.input(|i| i.key_pressed(Key::Enter));
        let mut submit = false;
        let mut cancel = false;

        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.background).inner_margin(Margin::same(22)))
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(format!("Store full-access token for {}", self.provider_label))
                        .strong()
                        .size(16.5)
                        .color(p.foreground),
                );
                ui.label(
                    RichText::new(if self.vault_exists {
                        format!("Updates '{}' in vault.enc", self.service)
                    } else {
                        format!("Creates vault.enc and stores '{}'", self.service)
                    })
                    .size(12.5)
                    .color(p.muted_foreground),
                );
                hairline_divider(ui, p);

                field_label(ui, &format!("Full-access API token ({})", self.service), p);
                ui.add_space(3.0);
                let r_tok = password_input(ui, &mut self.token, "Paste full-access API token...", p);
                if !self.focused_once {
                    r_tok.request_focus();
                    self.focused_once = true;
                }
                ui.add_space(10.0);

                field_label(
                    ui,
                    if self.vault_exists {
                        "Existing vault passphrase or PIN"
                    } else {
                        "Choose new vault passphrase or PIN"
                    },
                    p,
                );
                ui.add_space(3.0);
                let r_pw = password_input(ui, &mut self.pw1, "Vault passphrase or PIN...", p);
                if self.refocus_pw {
                    r_pw.request_focus();
                    self.refocus_pw = false;
                }

                if !self.vault_exists {
                    ui.add_space(10.0);
                    field_label(ui, "Confirm vault passphrase or PIN", p);
                    ui.add_space(3.0);
                    password_input(ui, &mut self.pw2, "Re-enter passphrase or PIN...", p);
                }

                if !self.error_msg.is_empty() {
                    ui.add_space(8.0);
                    error_banner(ui, &self.error_msg, p);
                }

                ui.add_space(14.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button("Encrypt & save", false, p)).clicked() {
                        submit = true;
                    }
                    if ui.add(secondary_button("Cancel", p)).clicked() {
                        cancel = true;
                    }
                });
            });

        if cancel {
            self.token.clear();
            self.pw1.clear();
            self.pw2.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        if submit || enter_pressed {
            let trimmed_tok = Zeroizing::new(self.token.trim().to_string());
            if trimmed_tok.is_empty() {
                self.error_msg = "API token is required.".to_string();
                return;
            }
            if self.pw1.len() < MIN_PASSPHRASE_LEN {
                self.error_msg = format!(
                    "Passphrase or PIN must be at least {MIN_PASSPHRASE_LEN} characters."
                );
                self.refocus_pw = true;
                return;
            }
            if !self.vault_exists && self.pw1.as_str() != self.pw2.as_str() {
                self.error_msg = "Passphrases do not match.".to_string();
                self.pw2.clear();
                return;
            }
            let pw = Zeroizing::new(self.pw1.as_str().to_string());
            match (self.on_save)(trimmed_tok, pw) {
                Ok(()) => {
                    *self.saved_slot = true;
                    self.token.clear();
                    self.pw1.clear();
                    self.pw2.clear();
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                Err(msg) => {
                    self.error_msg = msg;
                    self.pw1.clear();
                    self.refocus_pw = true;
                }
            }
        }
    }
}

pub fn show_set_token_dialog<F>(
    service: &str,
    provider_label: &str,
    vault_exists: bool,
    on_save: F,
) -> Result<DialogOutcome<()>, String>
where
    F: FnMut(Zeroizing<String>, Zeroizing<String>) -> Result<(), String>,
{
    let height = if vault_exists { 315.0 } else { 385.0 };
    let title = format!("api-gate: store token ({service})");
    let options = make_native_options(520.0, height, 440.0, height - 20.0);
    let mut saved = false;

    {
        let mut app_opt = Some(SetTokenApp {
            service,
            provider_label,
            vault_exists,
            on_save,
            palette: Palette::for_mode(detect_system_light_mode()),
            token: Zeroizing::new(String::new()),
            pw1: Zeroizing::new(String::new()),
            pw2: Zeroizing::new(String::new()),
            error_msg: String::new(),
            focused_once: false,
            refocus_pw: false,
            saved_slot: &mut saved,
        });
        run_scoped_native(&title, options, move |cc| {
            configure_fonts(&cc.egui_ctx);
            let pal = Palette::for_mode(resolve_is_light(&cc.egui_ctx));
            apply_palette(&cc.egui_ctx, pal);
            let mut app = app_opt.take().expect("creator called once");
            app.palette = pal;
            app
        })?;
    }

    if saved {
        Ok(DialogOutcome::Approved(()))
    } else {
        Ok(DialogOutcome::Cancelled)
    }
}

// ---------------------------------------------------------------------------
// 4. Passwd Dialog
// ---------------------------------------------------------------------------

struct PasswdApp<'a, F>
where
    F: FnMut(Zeroizing<String>, Zeroizing<String>) -> Result<(), String>,
{
    on_rotate: F,
    palette: Palette,
    old_pw: Zeroizing<String>,
    new_pw1: Zeroizing<String>,
    new_pw2: Zeroizing<String>,
    error_msg: String,
    focused_once: bool,
    refocus_old: bool,
    done_slot: &'a mut bool,
}

impl<'a, F> eframe::App for PasswdApp<'a, F>
where
    F: FnMut(Zeroizing<String>, Zeroizing<String>) -> Result<(), String>,
{
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let sys_light = resolve_is_light(ctx);
        if sys_light != self.palette.is_light {
            self.palette = Palette::for_mode(sys_light);
            apply_palette(ctx, self.palette);
        }
        let p = self.palette;

        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.old_pw.clear();
            self.new_pw1.clear();
            self.new_pw2.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let enter_pressed = ctx.input(|i| i.key_pressed(Key::Enter));
        let mut submit = false;
        let mut cancel = false;

        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.background).inner_margin(Margin::same(22)))
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Rotate vault passphrase or PIN")
                        .strong()
                        .size(16.5)
                        .color(p.foreground),
                );
                hairline_divider(ui, p);

                field_label(ui, "Current passphrase or PIN", p);
                ui.add_space(3.0);
                let r_old = password_input(ui, &mut self.old_pw, "Current passphrase...", p);
                if !self.focused_once || self.refocus_old {
                    r_old.request_focus();
                    self.focused_once = true;
                    self.refocus_old = false;
                }
                ui.add_space(10.0);

                field_label(ui, "New passphrase or PIN", p);
                ui.add_space(3.0);
                password_input(ui, &mut self.new_pw1, "Minimum 4 characters...", p);
                ui.add_space(10.0);

                field_label(ui, "Confirm new passphrase or PIN", p);
                ui.add_space(3.0);
                password_input(ui, &mut self.new_pw2, "Re-enter new passphrase...", p);

                if !self.error_msg.is_empty() {
                    ui.add_space(8.0);
                    error_banner(ui, &self.error_msg, p);
                }

                ui.add_space(14.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button("Update passphrase", false, p)).clicked() {
                        submit = true;
                    }
                    if ui.add(secondary_button("Cancel", p)).clicked() {
                        cancel = true;
                    }
                });
            });

        if cancel {
            self.old_pw.clear();
            self.new_pw1.clear();
            self.new_pw2.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        if submit || enter_pressed {
            if self.old_pw.is_empty() {
                self.error_msg = "Current passphrase is required.".to_string();
                self.refocus_old = true;
                return;
            }
            if self.new_pw1.len() < MIN_PASSPHRASE_LEN {
                self.error_msg = format!(
                    "New passphrase must be at least {MIN_PASSPHRASE_LEN} characters."
                );
                return;
            }
            if self.new_pw1.as_str() != self.new_pw2.as_str() {
                self.error_msg = "New passphrases do not match.".to_string();
                self.new_pw2.clear();
                return;
            }
            let cur = Zeroizing::new(self.old_pw.as_str().to_string());
            let next = Zeroizing::new(self.new_pw1.as_str().to_string());
            match (self.on_rotate)(cur, next) {
                Ok(()) => {
                    *self.done_slot = true;
                    self.old_pw.clear();
                    self.new_pw1.clear();
                    self.new_pw2.clear();
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                Err(msg) => {
                    self.error_msg = msg;
                    self.old_pw.clear();
                    self.refocus_old = true;
                }
            }
        }
    }
}

pub fn show_passwd_dialog<F>(on_rotate: F) -> Result<DialogOutcome<()>, String>
where
    F: FnMut(Zeroizing<String>, Zeroizing<String>) -> Result<(), String>,
{
    let options = make_native_options(480.0, 365.0, 420.0, 340.0);
    let mut done = false;

    {
        let mut app_opt = Some(PasswdApp {
            on_rotate,
            palette: Palette::for_mode(detect_system_light_mode()),
            old_pw: Zeroizing::new(String::new()),
            new_pw1: Zeroizing::new(String::new()),
            new_pw2: Zeroizing::new(String::new()),
            error_msg: String::new(),
            focused_once: false,
            refocus_old: false,
            done_slot: &mut done,
        });
        run_scoped_native("api-gate: change passphrase", options, move |cc| {
            configure_fonts(&cc.egui_ctx);
            let pal = Palette::for_mode(resolve_is_light(&cc.egui_ctx));
            apply_palette(&cc.egui_ctx, pal);
            let mut app = app_opt.take().expect("creator called once");
            app.palette = pal;
            app
        })?;
    }

    if done {
        Ok(DialogOutcome::Approved(()))
    } else {
        Ok(DialogOutcome::Cancelled)
    }
}

// ---------------------------------------------------------------------------
// 5. Simple Password Confirm Dialog (remove)
// ---------------------------------------------------------------------------

struct ConfirmApp<'a, T, F>
where
    F: FnMut(Zeroizing<String>) -> Result<T, String>,
{
    prompt: &'a str,
    button_label: &'a str,
    verify: F,
    palette: Palette,
    pw: Zeroizing<String>,
    error_msg: String,
    focused_once: bool,
    refocus_pw: bool,
    result_slot: &'a mut Option<T>,
}

impl<'a, T, F> eframe::App for ConfirmApp<'a, T, F>
where
    F: FnMut(Zeroizing<String>) -> Result<T, String>,
{
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let sys_light = resolve_is_light(ctx);
        if sys_light != self.palette.is_light {
            self.palette = Palette::for_mode(sys_light);
            apply_palette(ctx, self.palette);
        }
        let p = self.palette;

        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.pw.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        let enter_pressed = ctx.input(|i| i.key_pressed(Key::Enter));
        let mut submit = false;
        let mut cancel = false;

        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.background).inner_margin(Margin::same(22)))
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(self.prompt)
                        .strong()
                        .size(15.0)
                        .color(p.foreground),
                );
                hairline_divider(ui, p);

                field_label(ui, "Vault passphrase or PIN", p);
                ui.add_space(3.0);
                let r_pw = password_input(ui, &mut self.pw, "Enter vault passphrase or PIN...", p);
                if !self.focused_once || self.refocus_pw {
                    r_pw.request_focus();
                    self.focused_once = true;
                    self.refocus_pw = false;
                }

                if !self.error_msg.is_empty() {
                    ui.add_space(8.0);
                    error_banner(ui, &self.error_msg, p);
                }

                ui.add_space(14.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button(self.button_label, true, p)).clicked() {
                        submit = true;
                    }
                    if ui.add(secondary_button("Cancel", p)).clicked() {
                        cancel = true;
                    }
                });
            });

        if cancel {
            self.pw.clear();
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        if submit || enter_pressed {
            if self.pw.is_empty() {
                self.error_msg = "Passphrase is required.".to_string();
                self.refocus_pw = true;
                return;
            }
            let attempt = Zeroizing::new(self.pw.as_str().to_string());
            match (self.verify)(attempt) {
                Ok(val) => {
                    *self.result_slot = Some(val);
                    self.pw.clear();
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                Err(msg) => {
                    self.error_msg = msg;
                    self.pw.clear();
                    self.refocus_pw = true;
                }
            }
        }
    }
}

pub fn show_password_confirm_dialog<T, F>(
    title: &str,
    prompt: &str,
    button_label: &str,
    verify: F,
) -> Result<DialogOutcome<T>, String>
where
    F: FnMut(Zeroizing<String>) -> Result<T, String>,
{
    let options = make_native_options(460.0, 235.0, 400.0, 210.0);
    let mut output: Option<T> = None;

    {
        let mut app_opt = Some(ConfirmApp {
            prompt,
            button_label,
            verify,
            palette: Palette::for_mode(detect_system_light_mode()),
            pw: Zeroizing::new(String::new()),
            error_msg: String::new(),
            focused_once: false,
            refocus_pw: false,
            result_slot: &mut output,
        });
        run_scoped_native(title, options, move |cc| {
            configure_fonts(&cc.egui_ctx);
            let pal = Palette::for_mode(resolve_is_light(&cc.egui_ctx));
            apply_palette(&cc.egui_ctx, pal);
            let mut app = app_opt.take().expect("creator called once");
            app.palette = pal;
            app
        })?;
    }

    if let Some(val) = output {
        Ok(DialogOutcome::Approved(val))
    } else {
        Ok(DialogOutcome::Cancelled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oklch_matches_portfolio_paper_and_ink_tokens() {
        let paper = oklch(0.985, 0.006, 85.0);
        assert!(paper.r() > 245 && paper.g() > 245 && paper.b() > 240);

        let ink = oklch(0.145, 0.006, 255.0);
        assert!(ink.r() < 20 && ink.g() < 20 && ink.b() < 25);

        let poppy = oklch(0.575, 0.185, 32.0);
        assert!(poppy.r() > 190 && poppy.r() > poppy.g() && poppy.r() > poppy.b());
    }
}
