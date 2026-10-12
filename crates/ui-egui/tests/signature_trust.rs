//! Preferences ▸ Signatures: the CCA India trust set (e-Aadhaar) is off until switched on, and the
//! choice is remembered.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use pdfcraft_ui_egui::PdfCraftApp;

const SWITCH: &str = "Trust India's certifying authorities (CCA India)";

#[test]
fn the_cca_india_set_is_switched_on_in_preferences_and_remembered() {
    let mut h = Harness::builder().with_size(egui::vec2(1400.0, 900.0)).build_eframe(|_cc| {
        let mut app = PdfCraftApp::new();
        app.set_option("language", "en").unwrap();
        app.set_option("dialog", "preferences").unwrap();
        app
    });
    h.run_steps(4);
    assert!(!h.state().session.cca_india(), "off by default");
    click(&mut h, SWITCH);
    h.run_steps(2);
    assert!(h.state().session.cca_india());

    let saved = h.state().persist();
    let mut fresh = PdfCraftApp::new();
    fresh.restore(&saved);
    assert!(fresh.session.cca_india(), "remembered");

    // Switched off again, it stays off after a restart.
    click(&mut h, SWITCH);
    h.run_steps(2);
    assert!(!h.state().session.cca_india());
    let mut fresh = PdfCraftApp::new();
    fresh.restore(&h.state().persist());
    assert!(!fresh.session.cca_india());

    // Older settings without the key leave it off.
    let mut fresh = PdfCraftApp::new();
    fresh.restore("{}");
    assert!(!fresh.session.cca_india());
}

/// Preferences scrolls on a 900-point-tall window: bring the widget into view, then click it.
fn click(h: &mut Harness<'static, PdfCraftApp>, label: &str) {
    h.get_by_label(label).scroll_to_me();
    h.run_steps(20);
    h.get_by_label(label).click();
}
