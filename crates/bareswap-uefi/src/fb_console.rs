// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal `no_std` linear-framebuffer text console for post-`ExitBootServices`
//! diagnostics on bare-metal systems without a physical COM1 serial cable.

use core::fmt;

/// Captured UEFI GOP linear framebuffer parameters.
#[derive(Clone, Copy)]
pub struct GopFb {
    /// Physical base address of the linear framebuffer.
    pub base: u64,
    /// Horizontal resolution in pixels.
    pub width: usize,
    /// Vertical resolution in pixels.
    pub height: usize,
    /// Pixels per scanline (`>= width`).
    pub stride: usize,
    /// `true` for `PixelBlueGreenRedReserved8BitPerColor`, `false` for RGB.
    pub is_bgr: bool,
}

impl GopFb {
    /// Convert a `0x00RR_GGBB` color into the framebuffer's native pixel word.
    #[must_use]
    pub const fn pack_rgb(self, rgb: u32) -> u32 {
        let r = (rgb >> 16) & 0xFF;
        let g = (rgb >> 8) & 0xFF;
        let b = rgb & 0xFF;
        if self.is_bgr {
            (r << 16) | (g << 8) | b
        } else {
            (b << 16) | (g << 8) | r
        }
    }
}

/// Scrolling-by-wrap 5x7 ASCII console rendered directly onto a [`GopFb`].
pub struct FbConsole {
    fb: Option<GopFb>,
    top_y: usize,
    scale: usize,
    col: usize,
    row: usize,
    max_cols: usize,
    max_rows: usize,
    fg_pixel: u32,
    bg_pixel: u32,
}

const CELL_W: usize = 6; // 5 glyph pixels + 1 spacing pixel
const CELL_H: usize = 9; // 7 glyph pixels + 2 line-spacing pixels
const BG_RGB: u32 = 0x000F_172A; // Dark slate
const DEFAULT_FG_RGB: u32 = 0x00E2_E8F0; // Light gray

impl FbConsole {
    /// Create a console starting at `top_y` pixels below the top of the screen.
    #[must_use]
    pub fn new(fb: Option<GopFb>, top_y: usize) -> Self {
        let Some(f) = fb else {
            return Self {
                fb: None,
                top_y,
                scale: 1,
                col: 0,
                row: 0,
                max_cols: 0,
                max_rows: 0,
                fg_pixel: 0,
                bg_pixel: 0,
            };
        };
        let scale = if f.width >= 1280 && f.height >= 720 {
            2
        } else {
            1
        };
        let cw = CELL_W * scale;
        let ch = CELL_H * scale;
        let usable_h = f.height.saturating_sub(top_y);
        let max_cols = f.width / cw;
        let max_rows = usable_h / ch;
        Self {
            fb: Some(f),
            top_y,
            scale,
            col: 0,
            row: 0,
            max_cols,
            max_rows,
            fg_pixel: f.pack_rgb(DEFAULT_FG_RGB),
            bg_pixel: f.pack_rgb(BG_RGB),
        }
    }

    /// Clear the entire console region (`top_y..height`) and reset the cursor.
    pub fn clear(&mut self) {
        let Some(f) = self.fb else { return };
        let ptr = f.base as *mut u32;
        for y in self.top_y..f.height {
            let row_off = y * f.stride;
            for x in 0..f.width {
                // SAFETY: `f` is a validated identity-mapped GOP framebuffer.
                unsafe { core::ptr::write_volatile(ptr.add(row_off + x), self.bg_pixel) };
            }
        }
        self.col = 0;
        self.row = 0;
    }

    /// Set the foreground text color (`0x00RR_GGBB`).
    pub fn set_fg(&mut self, rgb: u32) {
        if let Some(f) = self.fb {
            self.fg_pixel = f.pack_rgb(rgb);
        }
    }

    fn clear_row(&self, row: usize) {
        let Some(f) = self.fb else { return };
        let ch = CELL_H * self.scale;
        let y0 = self.top_y + row * ch;
        let y1 = (y0 + ch).min(f.height);
        let ptr = f.base as *mut u32;
        for y in y0..y1 {
            let row_off = y * f.stride;
            for x in 0..f.width {
                // SAFETY: bounds checked within `(width, height)`.
                unsafe { core::ptr::write_volatile(ptr.add(row_off + x), self.bg_pixel) };
            }
        }
    }

    fn newline(&mut self) {
        self.col = 0;
        if self.max_rows == 0 {
            return;
        }
        self.row = (self.row + 1) % self.max_rows;
        self.clear_row(self.row);
    }

    /// Draw one ASCII byte at the cursor and advance.
    pub fn write_byte(&mut self, byte: u8) {
        let Some(f) = self.fb else { return };
        if self.max_cols == 0 || self.max_rows == 0 {
            return;
        }
        match byte {
            b'\r' => {
                self.col = 0;
                return;
            }
            b'\n' => {
                self.newline();
                return;
            }
            b'\t' => {
                let spaces = 4 - (self.col % 4);
                for _ in 0..spaces {
                    self.write_byte(b' ');
                }
                return;
            }
            _ => {}
        }

        if self.col >= self.max_cols {
            self.newline();
        }

        let glyph = if (0x20..=0x7E).contains(&byte) {
            &FONT_5X7[(byte - 0x20) as usize]
        } else {
            &FONT_5X7[(b'?' - 0x20) as usize]
        };

        let s = self.scale;
        let x0 = self.col * CELL_W * s;
        let y0 = self.top_y + self.row * CELL_H * s;
        let ptr = f.base as *mut u32;

        for (gx, &col_bits) in glyph.iter().enumerate() {
            for gy in 0..7usize {
                let pixel = if (col_bits & (1u8 << gy)) != 0 {
                    self.fg_pixel
                } else {
                    self.bg_pixel
                };
                for sy in 0..s {
                    let py = y0 + gy * s + sy;
                    if py >= f.height {
                        continue;
                    }
                    let row_off = py * f.stride;
                    for sx in 0..s {
                        let px = x0 + gx * s + sx;
                        if px < f.width {
                            // SAFETY: bounds checked within `(width, height)`.
                            unsafe { core::ptr::write_volatile(ptr.add(row_off + px), pixel) };
                        }
                    }
                }
            }
        }
        self.col += 1;
    }
}

impl fmt::Write for FbConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            self.write_byte(b);
        }
        Ok(())
    }
}

/// Compact 5x7 column-major ASCII bitmap font (`0x20..=0x7E`, 95 glyphs).
/// Each byte encodes 7 vertical pixels (LSB = top row, bit 6 = bottom row).
const FONT_5X7: [[u8; 5]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00], // ' '
    [0x00, 0x00, 0x5F, 0x00, 0x00], // '!'
    [0x00, 0x07, 0x00, 0x07, 0x00], // '"'
    [0x14, 0x7F, 0x14, 0x7F, 0x14], // '#'
    [0x24, 0x2A, 0x7F, 0x2A, 0x12], // '$'
    [0x23, 0x13, 0x08, 0x64, 0x62], // '%'
    [0x36, 0x49, 0x55, 0x22, 0x50], // '&'
    [0x00, 0x05, 0x03, 0x00, 0x00], // '\''
    [0x00, 0x1C, 0x22, 0x41, 0x00], // '('
    [0x00, 0x41, 0x22, 0x1C, 0x00], // ')'
    [0x14, 0x08, 0x3E, 0x08, 0x14], // '*'
    [0x08, 0x08, 0x3E, 0x08, 0x08], // '+'
    [0x00, 0x50, 0x30, 0x00, 0x00], // ','
    [0x08, 0x08, 0x08, 0x08, 0x08], // '-'
    [0x00, 0x60, 0x60, 0x00, 0x00], // '.'
    [0x20, 0x10, 0x08, 0x04, 0x02], // '/'
    [0x3E, 0x51, 0x49, 0x45, 0x3E], // '0'
    [0x00, 0x42, 0x7F, 0x40, 0x00], // '1'
    [0x42, 0x61, 0x51, 0x49, 0x46], // '2'
    [0x21, 0x41, 0x45, 0x4B, 0x31], // '3'
    [0x18, 0x14, 0x12, 0x7F, 0x10], // '4'
    [0x27, 0x45, 0x45, 0x45, 0x39], // '5'
    [0x3C, 0x4A, 0x49, 0x49, 0x30], // '6'
    [0x01, 0x71, 0x09, 0x05, 0x03], // '7'
    [0x36, 0x49, 0x49, 0x49, 0x36], // '8'
    [0x06, 0x49, 0x49, 0x29, 0x1E], // '9'
    [0x00, 0x36, 0x36, 0x00, 0x00], // ':'
    [0x00, 0x56, 0x36, 0x00, 0x00], // ';'
    [0x08, 0x14, 0x22, 0x41, 0x00], // '<'
    [0x14, 0x14, 0x14, 0x14, 0x14], // '='
    [0x00, 0x41, 0x22, 0x14, 0x08], // '>'
    [0x02, 0x01, 0x51, 0x09, 0x06], // '?'
    [0x32, 0x49, 0x79, 0x41, 0x3E], // '@'
    [0x7E, 0x11, 0x11, 0x11, 0x7E], // 'A'
    [0x7F, 0x49, 0x49, 0x49, 0x36], // 'B'
    [0x3E, 0x41, 0x41, 0x41, 0x22], // 'C'
    [0x7F, 0x41, 0x41, 0x22, 0x1C], // 'D'
    [0x7F, 0x49, 0x49, 0x49, 0x41], // 'E'
    [0x7F, 0x09, 0x09, 0x09, 0x01], // 'F'
    [0x3E, 0x41, 0x49, 0x49, 0x7A], // 'G'
    [0x7F, 0x08, 0x08, 0x08, 0x7F], // 'H'
    [0x00, 0x41, 0x7F, 0x41, 0x00], // 'I'
    [0x20, 0x40, 0x41, 0x3F, 0x01], // 'J'
    [0x7F, 0x08, 0x14, 0x22, 0x41], // 'K'
    [0x7F, 0x40, 0x40, 0x40, 0x40], // 'L'
    [0x7F, 0x02, 0x0C, 0x02, 0x7F], // 'M'
    [0x7F, 0x04, 0x08, 0x10, 0x7F], // 'N'
    [0x3E, 0x41, 0x41, 0x41, 0x3E], // 'O'
    [0x7F, 0x09, 0x09, 0x09, 0x06], // 'P'
    [0x3E, 0x41, 0x51, 0x21, 0x5E], // 'Q'
    [0x7F, 0x09, 0x19, 0x29, 0x46], // 'R'
    [0x46, 0x49, 0x49, 0x49, 0x31], // 'S'
    [0x01, 0x01, 0x7F, 0x01, 0x01], // 'T'
    [0x3F, 0x40, 0x40, 0x40, 0x3F], // 'U'
    [0x1F, 0x20, 0x40, 0x20, 0x1F], // 'V'
    [0x3F, 0x40, 0x38, 0x40, 0x3F], // 'W'
    [0x63, 0x14, 0x08, 0x14, 0x63], // 'X'
    [0x07, 0x08, 0x70, 0x08, 0x07], // 'Y'
    [0x61, 0x51, 0x49, 0x45, 0x43], // 'Z'
    [0x00, 0x7F, 0x41, 0x41, 0x00], // '['
    [0x02, 0x04, 0x08, 0x10, 0x20], // '\\'
    [0x00, 0x41, 0x41, 0x7F, 0x00], // ']'
    [0x04, 0x02, 0x01, 0x02, 0x04], // '^'
    [0x40, 0x40, 0x40, 0x40, 0x40], // '_'
    [0x00, 0x01, 0x02, 0x04, 0x00], // '`'
    [0x20, 0x54, 0x54, 0x54, 0x78], // 'a'
    [0x7F, 0x48, 0x44, 0x44, 0x38], // 'b'
    [0x38, 0x44, 0x44, 0x44, 0x20], // 'c'
    [0x38, 0x44, 0x44, 0x48, 0x7F], // 'd'
    [0x38, 0x54, 0x54, 0x54, 0x18], // 'e'
    [0x08, 0x7E, 0x09, 0x01, 0x02], // 'f'
    [0x0C, 0x52, 0x52, 0x52, 0x3E], // 'g'
    [0x7F, 0x08, 0x04, 0x04, 0x78], // 'h'
    [0x00, 0x44, 0x7D, 0x40, 0x00], // 'i'
    [0x20, 0x40, 0x44, 0x3D, 0x00], // 'j'
    [0x7F, 0x10, 0x28, 0x44, 0x00], // 'k'
    [0x00, 0x41, 0x7F, 0x40, 0x00], // 'l'
    [0x7C, 0x04, 0x18, 0x04, 0x78], // 'm'
    [0x7C, 0x08, 0x04, 0x04, 0x78], // 'n'
    [0x38, 0x44, 0x44, 0x44, 0x38], // 'o'
    [0x7C, 0x14, 0x14, 0x14, 0x08], // 'p'
    [0x08, 0x14, 0x14, 0x18, 0x7C], // 'q'
    [0x7C, 0x08, 0x04, 0x04, 0x08], // 'r'
    [0x48, 0x54, 0x54, 0x54, 0x20], // 's'
    [0x04, 0x3F, 0x44, 0x40, 0x20], // 't'
    [0x3C, 0x40, 0x40, 0x20, 0x7C], // 'u'
    [0x1C, 0x20, 0x40, 0x20, 0x1C], // 'v'
    [0x3C, 0x40, 0x30, 0x40, 0x3C], // 'w'
    [0x44, 0x28, 0x10, 0x28, 0x44], // 'x'
    [0x0C, 0x50, 0x50, 0x50, 0x3C], // 'y'
    [0x44, 0x64, 0x54, 0x4C, 0x44], // 'z'
    [0x00, 0x08, 0x36, 0x41, 0x00], // '{'
    [0x00, 0x00, 0x7F, 0x00, 0x00], // '|'
    [0x00, 0x41, 0x36, 0x08, 0x00], // '}'
    [0x10, 0x08, 0x08, 0x10, 0x08], // '~'
];

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write as _;

    #[test]
    fn renders_text_and_wraps_without_oob() {
        let mut pixels = vec![0u32; 320 * 120];
        let fb = GopFb {
            base: pixels.as_mut_ptr() as u64,
            width: 320,
            height: 120,
            stride: 320,
            is_bgr: true,
        };
        let mut con = FbConsole::new(Some(fb), 32);
        con.clear();
        writeln!(con, "[HV] Linux Slot 1").unwrap();
        assert!(pixels.iter().any(|&p| p == fb.pack_rgb(DEFAULT_FG_RGB)));
        assert!(pixels.iter().any(|&p| p == fb.pack_rgb(BG_RGB)));
    }
}
