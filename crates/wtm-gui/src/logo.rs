//! The Housecat TaskMan logo, drawn in code so every size is crisp: a stylized
//! geometric housecat with pointed ears, emerald eyes, an amber nose, and a
//! performance gauge arc on a dark tile.
//!
//! Used for the window and tray icons; the tests also write the committed
//! `assets/housecat-taskman.ico` (embedded in the executables and the installer)
//! and `assets/logo.svg`.

use std::f32::consts::PI;

const BG_TOP: [f32; 3] = [0.16, 0.18, 0.27];
const BG_BOTTOM: [f32; 3] = [0.08, 0.09, 0.15];
const CAT_FILL: [f32; 3] = [0.95, 0.96, 0.98];
const INNER_EAR: [f32; 3] = [0.87, 0.47, 0.24];
const EYE_GREEN: [f32; 3] = [0.31, 0.78, 0.47];
const NOSE_ORANGE: [f32; 3] = [0.87, 0.47, 0.24];
const PUPIL_DARK: [f32; 3] = [0.08, 0.09, 0.15];

/// Cat head and gauge geometry in unit coordinates (0..1, y down).
const HEAD_CENTER: (f32, f32) = (0.50, 0.56);
const HEAD_RX: f32 = 0.29;
const HEAD_RY: f32 = 0.24;

const LEFT_EAR: [(f32, f32); 3] = [(0.23, 0.52), (0.24, 0.21), (0.44, 0.36)];
const RIGHT_EAR: [(f32, f32); 3] = [(0.77, 0.52), (0.76, 0.21), (0.56, 0.36)];
const LEFT_INNER_EAR: [(f32, f32); 3] = [(0.27, 0.47), (0.28, 0.28), (0.40, 0.38)];
const RIGHT_INNER_EAR: [(f32, f32); 3] = [(0.73, 0.47), (0.72, 0.28), (0.60, 0.38)];

const LEFT_EYE: (f32, f32) = (0.39, 0.54);
const RIGHT_EYE: (f32, f32) = (0.61, 0.54);
const EYE_R: f32 = 0.062;
const PUPIL_RX: f32 = 0.020;
const PUPIL_RY: f32 = 0.044;

const NOSE_TRI: [(f32, f32); 3] = [(0.455, 0.625), (0.545, 0.625), (0.50, 0.685)];

/// Lower performance arc curving beneath the cat's chin.
const ARC_CENTER: (f32, f32) = (0.50, 0.54);
const ARC_RADIUS: f32 = 0.37;
const ARC_RING: f32 = 0.055;
/// Bottom arc spanning 100 degrees from lower-left (-140 deg) to lower-right (-40 deg).
const ARC_START_DEG: f32 = -140.0;
const ARC_SPAN_DEG: f32 = 100.0;

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [0, 1, 2].map(|i| a[i] + (b[i] - a[i]) * t)
}

/// Coverage of a shape with signed distance `d` (negative inside), with
/// one-pixel anti-aliasing.
fn cover(d: f32, px: f32) -> f32 {
    (0.5 - d / px).clamp(0.0, 1.0)
}

fn rounded_square(x: f32, y: f32, r: f32) -> f32 {
    let qx = (x - 0.5).abs() - (0.5 - r);
    let qy = (y - 0.5).abs() - (0.5 - r);
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    outside + qx.max(qy).min(0.0) - r
}

fn ellipse(x: f32, y: f32, c: (f32, f32), rx: f32, ry: f32) -> f32 {
    let nx = (x - c.0) / rx;
    let ny = (y - c.1) / ry;
    let k0 = (nx * nx + ny * ny).sqrt();
    if k0 < 1e-6 {
        return -rx.min(ry);
    }
    let gx = nx / rx;
    let gy = ny / ry;
    let k1 = (gx * gx + gy * gy).sqrt();
    k0 * (k0 - 1.0) / k1
}

/// Signed distance to a triangle (negative inside, positive outside).
fn triangle(x: f32, y: f32, pts: [(f32, f32); 3]) -> f32 {
    let [p0, p1, p2] = pts;
    let e0 = (p1.0 - p0.0, p1.1 - p0.1);
    let e1 = (p2.0 - p1.0, p2.1 - p1.1);
    let e2 = (p0.0 - p2.0, p0.1 - p2.1);

    let v0 = (x - p0.0, y - p0.1);
    let v1 = (x - p1.0, y - p1.1);
    let v2 = (x - p2.0, y - p2.1);

    let proj = |v: (f32, f32), e: (f32, f32)| {
        let t = ((v.0 * e.0 + v.1 * e.1) / (e.0 * e.0 + e.1 * e.1)).clamp(0.0, 1.0);
        let dx = v.0 - e.0 * t;
        let dy = v.1 - e.1 * t;
        dx * dx + dy * dy
    };

    let d2 = proj(v0, e0).min(proj(v1, e1)).min(proj(v2, e2));
    let s = (e0.0 * e2.1 - e0.1 * e2.0).signum();
    let c0 = s * (v0.0 * e0.1 - v0.1 * e0.0);
    let c1 = s * (v1.0 * e1.1 - v1.1 * e1.0);
    let c2 = s * (v2.0 * e2.1 - v2.1 * e2.0);
    let inside = c0.min(c1).min(c2) >= 0.0;
    if inside { -d2.sqrt() } else { d2.sqrt() }
}

fn arc_angle(t: f32) -> f32 {
    (ARC_START_DEG + ARC_SPAN_DEG * t) * PI / 180.0
}

fn lower_arc_position(dx: f32, dy: f32) -> Option<f32> {
    let deg = (-dy).atan2(dx).to_degrees(); // y up
    let along = (deg - ARC_START_DEG).rem_euclid(360.0);
    (along <= ARC_SPAN_DEG).then_some(along / ARC_SPAN_DEG)
}

/// Premultiplied-free RGBA of the logo at `size` x `size` pixels.
pub fn rgba(size: u32) -> Vec<u8> {
    let px = 1.0 / size as f32;
    let mut out = Vec::with_capacity((size * size * 4) as usize);

    for row in 0..size {
        for col in 0..size {
            let x = (col as f32 + 0.5) * px;
            let y = (row as f32 + 0.5) * px;

            // Dark rounded tile.
            let tile = cover(rounded_square(x, y, 0.22), px);
            let mut color = mix(BG_TOP, BG_BOTTOM, y);

            // Lower performance gauge arc (green to amber-orange).
            let (adx, ady) = (x - ARC_CENTER.0, y - ARC_CENTER.1);
            let adist = (adx * adx + ady * ady).sqrt();
            let ring = (adist - ARC_RADIUS).abs() - ARC_RING / 2.0;
            let pos = lower_arc_position(adx, ady);
            let cap = |t: f32| {
                let a = arc_angle(t);
                let c = (
                    ARC_CENTER.0 + a.cos() * ARC_RADIUS,
                    ARC_CENTER.1 - a.sin() * ARC_RADIUS,
                );
                ((x - c.0).powi(2) + (y - c.1).powi(2)).sqrt() - ARC_RING / 2.0
            };
            let arc = match pos {
                Some(_) => ring,
                None => cap(0.0).min(cap(1.0)),
            };
            let arc_cover = cover(arc, px);
            if arc_cover > 0.0 {
                let t = pos.unwrap_or(if cap(0.0) < cap(1.0) { 0.0 } else { 1.0 });
                let lit = mix(EYE_GREEN, NOSE_ORANGE, t);
                color = mix(color, lit, arc_cover);
            }

            // Cat silhouette: head ellipse unioned with both pointed ears.
            let head = ellipse(x, y, HEAD_CENTER, HEAD_RX, HEAD_RY);
            let ears = triangle(x, y, LEFT_EAR).min(triangle(x, y, RIGHT_EAR)) - 0.018;
            let cat_d = head.min(ears);
            color = mix(color, CAT_FILL, cover(cat_d, px));

            // Warm amber inner ears.
            let inner_ears =
                triangle(x, y, LEFT_INNER_EAR).min(triangle(x, y, RIGHT_INNER_EAR)) - 0.008;
            color = mix(color, INNER_EAR, cover(inner_ears, px));

            // Emerald cat eyes with vertical slit pupils.
            let left_eye = ((x - LEFT_EYE.0).powi(2) + (y - LEFT_EYE.1).powi(2)).sqrt() - EYE_R;
            let right_eye =
                ((x - RIGHT_EYE.0).powi(2) + (y - RIGHT_EYE.1).powi(2)).sqrt() - EYE_R;
            color = mix(color, EYE_GREEN, cover(left_eye.min(right_eye), px));

            let left_pupil = ellipse(x, y, LEFT_EYE, PUPIL_RX, PUPIL_RY);
            let right_pupil = ellipse(x, y, RIGHT_EYE, PUPIL_RX, PUPIL_RY);
            color = mix(color, PUPIL_DARK, cover(left_pupil.min(right_pupil), px));

            // Amber-orange triangular nose.
            let nose = triangle(x, y, NOSE_TRI) - 0.008;
            color = mix(color, NOSE_ORANGE, cover(nose, px));

            out.extend(color.map(|c| (c.clamp(0.0, 1.0) * 255.0).round() as u8));
            out.push((tile * 255.0).round() as u8);
        }
    }
    out
}

/// A Windows `.ico` file holding the logo at the usual sizes (32-bit BMP).
/// Only the asset tests use it; the build embeds the committed file.
#[cfg(test)]
pub fn ico() -> Vec<u8> {
    const SIZES: [u32; 9] = [16, 20, 24, 32, 48, 64, 96, 128, 256];
    let images: Vec<Vec<u8>> = SIZES.iter().map(|&s| bmp(s)).collect();
    let mut out = Vec::new();
    out.extend(0u16.to_le_bytes()); // reserved
    out.extend(1u16.to_le_bytes()); // type: icon
    out.extend((SIZES.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * SIZES.len() as u32;
    for (s, img) in SIZES.iter().zip(&images) {
        let dim = if *s >= 256 { 0 } else { *s as u8 };
        out.extend([dim, dim, 0, 0]);
        out.extend(1u16.to_le_bytes()); // planes
        out.extend(32u16.to_le_bytes()); // bits per pixel
        out.extend((img.len() as u32).to_le_bytes());
        out.extend(offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images {
        out.extend(img);
    }
    out
}

/// One icon image: BITMAPINFOHEADER, bottom-up BGRA pixels, AND mask.
#[cfg(test)]
fn bmp(size: u32) -> Vec<u8> {
    let rgba = rgba(size);
    let mask_row = size.div_ceil(32) * 4;
    let mut out = Vec::new();
    out.extend(40u32.to_le_bytes());
    out.extend((size as i32).to_le_bytes());
    out.extend((size as i32 * 2).to_le_bytes()); // colour + mask
    out.extend(1u16.to_le_bytes());
    out.extend(32u16.to_le_bytes());
    out.extend([0u8; 24]); // no compression, sizes and palette unused
    for row in (0..size).rev() {
        for col in 0..size {
            let i = ((row * size + col) * 4) as usize;
            out.extend([rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
        }
    }
    // Alpha carries the shape; the mask is all zeros.
    out.extend(std::iter::repeat_n(0u8, (mask_row * size) as usize));
    out
}

/// The logo as an SVG document (README, website).
#[cfg(test)]
pub fn svg() -> String {
    let hex = |c: [f32; 3]| {
        format!(
            "#{:02x}{:02x}{:02x}",
            (c[0] * 255.0).round() as u8,
            (c[1] * 255.0).round() as u8,
            (c[2] * 255.0).round() as u8
        )
    };
    let s = |v: f32| v * 256.0;
    let pts = |tri: [(f32, f32); 3]| {
        format!(
            "{:.1},{:.1} {:.1},{:.1} {:.1},{:.1}",
            s(tri[0].0),
            s(tri[0].1),
            s(tri[1].0),
            s(tri[1].1),
            s(tri[2].0),
            s(tri[2].1),
        )
    };
    let arc_pt = |t: f32| {
        let a = arc_angle(t);
        (
            s(ARC_CENTER.0 + a.cos() * ARC_RADIUS),
            s(ARC_CENTER.1 - a.sin() * ARC_RADIUS),
        )
    };
    let (asx, asy) = arc_pt(0.0);
    let (aex, aey) = arc_pt(1.0);
    let ar = s(ARC_RADIUS);
    let aw = s(ARC_RING);

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="{bg_top}"/>
      <stop offset="1" stop-color="{bg_bottom}"/>
    </linearGradient>
    <linearGradient id="gauge" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="{green}"/>
      <stop offset="1" stop-color="{orange}"/>
    </linearGradient>
  </defs>
  <rect width="256" height="256" rx="56" fill="url(#bg)"/>
  <path d="M {asx:.1} {asy:.1} A {ar:.1} {ar:.1} 0 0 0 {aex:.1} {aey:.1}" fill="none" stroke="url(#gauge)" stroke-width="{aw:.1}" stroke-linecap="round"/>
  <polygon points="{left_ear}" fill="{cat}" stroke="{cat}" stroke-width="9" stroke-linejoin="round"/>
  <polygon points="{right_ear}" fill="{cat}" stroke="{cat}" stroke-width="9" stroke-linejoin="round"/>
  <ellipse cx="{hx:.1}" cy="{hy:.1}" rx="{hrx:.1}" ry="{hry:.1}" fill="{cat}"/>
  <polygon points="{left_inner}" fill="{orange}" stroke="{orange}" stroke-width="4" stroke-linejoin="round"/>
  <polygon points="{right_inner}" fill="{orange}" stroke="{orange}" stroke-width="4" stroke-linejoin="round"/>
  <circle cx="{lex:.1}" cy="{ley:.1}" r="{er:.1}" fill="{green}"/>
  <circle cx="{rex:.1}" cy="{rey:.1}" r="{er:.1}" fill="{green}"/>
  <ellipse cx="{lex:.1}" cy="{ley:.1}" rx="{prx:.1}" ry="{pry:.1}" fill="{pupil}"/>
  <ellipse cx="{rex:.1}" cy="{rey:.1}" rx="{prx:.1}" ry="{pry:.1}" fill="{pupil}"/>
  <polygon points="{nose}" fill="{orange}" stroke="{orange}" stroke-width="4" stroke-linejoin="round"/>
</svg>
"##,
        bg_top = hex(BG_TOP),
        bg_bottom = hex(BG_BOTTOM),
        green = hex(EYE_GREEN),
        orange = hex(NOSE_ORANGE),
        cat = hex(CAT_FILL),
        pupil = hex(PUPIL_DARK),
        left_ear = pts(LEFT_EAR),
        right_ear = pts(RIGHT_EAR),
        left_inner = pts(LEFT_INNER_EAR),
        right_inner = pts(RIGHT_INNER_EAR),
        hx = s(HEAD_CENTER.0),
        hy = s(HEAD_CENTER.1),
        hrx = s(HEAD_RX),
        hry = s(HEAD_RY),
        lex = s(LEFT_EYE.0),
        ley = s(LEFT_EYE.1),
        rex = s(RIGHT_EYE.0),
        rey = s(RIGHT_EYE.1),
        er = s(EYE_R),
        prx = s(PUPIL_RX),
        pry = s(PUPIL_RY),
        nose = pts(NOSE_TRI),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(img: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * size + x) * 4) as usize;
        [img[i], img[i + 1], img[i + 2], img[i + 3]]
    }

    #[test]
    fn draws_a_tile_with_a_housecat_and_gauge() {
        let s = 64;
        let img = rgba(s);
        assert_eq!(img.len(), (s * s * 4) as usize);
        // Corners are transparent, the centre is opaque.
        assert_eq!(pixel(&img, s, 0, 0)[3], 0);
        assert_eq!(pixel(&img, s, 32, 32)[3], 255);
        // The cat's forehead is crisp off-white.
        let forehead = pixel(&img, s, 32, (s as f32 * 0.44) as u32);
        assert!(forehead[0] > 230 && forehead[1] > 230, "{forehead:?}");
        // The left eye iris (just beside the pupil) is emerald green.
        let eye = pixel(&img, s, (s as f32 * (LEFT_EYE.0 - 0.035)) as u32, (s as f32 * LEFT_EYE.1) as u32);
        assert!(eye[1] > eye[0] && eye[1] > eye[2], "{eye:?}");
        // The nose is warm amber-orange.
        let nose = pixel(&img, s, 32, (s as f32 * 0.65) as u32);
        assert!(nose[0] > 180 && nose[1] > 80 && nose[2] < 130, "{nose:?}");
        assert_eq!(
            lower_arc_position(0.0, -1.0),
            None,
            "straight up is outside the lower arc"
        );
    }

    #[test]
    fn ico_has_every_size() {
        let ico = ico();
        assert_eq!(&ico[0..4], &[0, 0, 1, 0]);
        assert_eq!(u16::from_le_bytes([ico[4], ico[5]]), 9);
        // The 256 px entry is written as size 0.
        assert_eq!(ico[6 + 16 * 8], 0);
        let last_size =
            u32::from_le_bytes(ico[6 + 16 * 8 + 8..6 + 16 * 8 + 12].try_into().unwrap());
        assert_eq!(last_size, 40 + 256 * 256 * 4 + 32 * 256);
    }

    #[test]
    fn executable_embeds_the_product_icon() {
        let path = std::env::current_exe().unwrap();
        let icon = wtm_core::small_icon(&path.to_string_lossy()).expect("executable icon resource");
        assert!(
            icon.rgba.as_chunks::<4>().0.iter().any(|p| p[3] > 128
                && p[0] > 180
                && p[1] > 80
                && p[1] < 180
                && p[2] < 130),
            "product orange missing"
        );
        assert!(
            icon.rgba
                .as_chunks::<4>()
                .0
                .iter()
                .any(|p| p[3] > 128 && p[1] > 140 && p[0] < 180),
            "emerald green missing"
        );
    }

    /// The committed assets must match the code; regenerate them with
    /// `cargo test -p wtm-gui write_assets -- --ignored`.
    #[test]
    fn committed_assets_are_up_to_date() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets");
        assert!(
            std::fs::read(format!("{root}/housecat-taskman.ico")).unwrap() == ico(),
            "Regenerate the multi-size icon with the write_assets test"
        );
        assert_eq!(
            std::fs::read_to_string(format!("{root}/logo.svg")).unwrap(),
            svg()
        );
    }

    #[test]
    #[ignore = "regenerates the committed assets"]
    fn write_assets() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets");
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(format!("{root}/housecat-taskman.ico"), ico()).unwrap();
        std::fs::write(format!("{root}/logo.svg"), svg()).unwrap();
    }
}
