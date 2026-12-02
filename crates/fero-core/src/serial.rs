// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Serial console settings: which port, and how the line is set up
//! (ported from FeroSSH, made to work for every platform).
//!
//! The line is written like `115200,8N1,rtscts`: the speed, the framing
//! (data bits, parity N/O/E/M/S, stop bits 1, 1.5 or 2) and the flow
//! control (`none`, `xonxoff`, `rtscts` or `dsrdtr`), each optional and in
//! any order. What is left out is 9600 8N1 with no flow control, the
//! usual console default of switches, routers and boards. A serial
//! profile keeps its port in [`Profile::host`](crate::config::Profile::host)
//! and the line in [`Profile::serial`](crate::config::Profile::serial).
//!
//! fero-core never opens a port: this is only the data.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Parity bit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Parity {
    /// No parity bit.
    #[default]
    None,
    /// Odd parity.
    Odd,
    /// Even parity.
    Even,
    /// Always 1.
    Mark,
    /// Always 0.
    Space,
}

impl Parity {
    fn letter(self) -> char {
        match self {
            Parity::None => 'N',
            Parity::Odd => 'O',
            Parity::Even => 'E',
            Parity::Mark => 'M',
            Parity::Space => 'S',
        }
    }
}

/// Stop bits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StopBits {
    /// One.
    #[default]
    One,
    /// One and a half (Windows only; elsewhere opened as two).
    OneAndHalf,
    /// Two.
    Two,
}

/// Flow control.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Flow {
    /// None.
    #[default]
    None,
    /// Software flow control: XON/XOFF characters in the data.
    XonXoff,
    /// Hardware flow control on the RTS and CTS lines.
    RtsCts,
    /// Hardware flow control on the DTR and DSR lines (Windows only;
    /// elsewhere refused when the port is opened).
    DsrDtr,
}

impl Flow {
    /// Every kind, in the order a form offers them.
    pub const ALL: [Flow; 4] = [Flow::None, Flow::XonXoff, Flow::RtsCts, Flow::DsrDtr];

    /// As written in the settings: `none`, `xonxoff`, `rtscts`, `dsrdtr`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Flow::None => "none",
            Flow::XonXoff => "xonxoff",
            Flow::RtsCts => "rtscts",
            Flow::DsrDtr => "dsrdtr",
        }
    }

    /// How a form shows it.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Flow::None => "none",
            Flow::XonXoff => "XON/XOFF (software)",
            Flow::RtsCts => "RTS/CTS (hardware)",
            Flow::DsrDtr => "DSR/DTR (hardware)",
        }
    }

    fn parse(text: &str) -> Option<Flow> {
        match text.to_ascii_lowercase().replace(['/', '-'], "").as_str() {
            "none" | "off" => Some(Flow::None),
            "xonxoff" | "xon" | "software" => Some(Flow::XonXoff),
            "rtscts" | "hardware" => Some(Flow::RtsCts),
            "dsrdtr" | "dtrdsr" => Some(Flow::DsrDtr),
            _ => None,
        }
    }
}

/// The speeds a form offers; any other speed can be typed.
pub const SPEEDS: [u32; 9] = [
    1200, 2400, 4800, 9600, 19_200, 38_400, 57_600, 115_200, 230_400,
];
/// The highest speed accepted, above what USB serial adapters reach.
pub const MAX_SPEED: u32 = 4_000_000;
/// The framings a form offers.
pub const FRAMINGS: [&str; 6] = ["8N1", "8E1", "8O1", "7E1", "7O1", "8N2"];

/// How a serial line is set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineSettings {
    /// Bits per second.
    pub speed: u32,
    /// 5 to 8.
    pub data_bits: u8,
    /// Parity.
    pub parity: Parity,
    /// Stop bits.
    pub stop_bits: StopBits,
    /// Flow control.
    pub flow: Flow,
}

impl Default for LineSettings {
    fn default() -> Self {
        Self {
            speed: 9600,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: StopBits::One,
            flow: Flow::None,
        }
    }
}

impl LineSettings {
    /// The default, 9600 8N1 without flow control.
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The framing as written: `8N1`, `7E1`, `8N1.5`.
    #[must_use]
    pub fn framing(&self) -> String {
        let stop = match self.stop_bits {
            StopBits::One => "1",
            StopBits::OneAndHalf => "1.5",
            StopBits::Two => "2",
        };
        format!("{}{}{stop}", self.data_bits, self.parity.letter())
    }

    /// Sets the framing from text like `8N1`; `false` if it is not one.
    pub fn set_framing(&mut self, text: &str) -> bool {
        let text = text.to_ascii_uppercase();
        let mut chars = text.chars();
        let (Some(bits), Some(parity)) = (chars.next(), chars.next()) else {
            return false;
        };
        let data_bits = match bits {
            '5' => 5,
            '6' => 6,
            '7' => 7,
            '8' => 8,
            _ => return false,
        };
        let parity = match parity {
            'N' => Parity::None,
            'O' => Parity::Odd,
            'E' => Parity::Even,
            'M' => Parity::Mark,
            'S' => Parity::Space,
            _ => return false,
        };
        let stop_bits = match chars.as_str() {
            "1" => StopBits::One,
            "1.5" => StopBits::OneAndHalf,
            "2" => StopBits::Two,
            _ => return false,
        };
        self.data_bits = data_bits;
        self.parity = parity;
        self.stop_bits = stop_bits;
        true
    }

    /// Settings like `115200,8N1,rtscts`; each part is optional and the
    /// parts may come in any order, split by commas or spaces.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut out = Self::default();
        for part in text
            .split([',', ' ', '\t'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            if let Ok(speed) = part.parse::<u32>() {
                if !(50..=MAX_SPEED).contains(&speed) {
                    return None;
                }
                out.speed = speed;
            } else if let Some(flow) = Flow::parse(part) {
                out.flow = flow;
            } else if !out.set_framing(part) {
                return None;
            }
        }
        Some(out)
    }
}

impl fmt::Display for LineSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{},{},{}", self.speed, self.framing(), self.flow.name())
    }
}

impl Serialize for LineSettings {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for LineSettings {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text)
            .ok_or_else(|| serde::de::Error::custom(format!("not serial line settings: {text}")))
    }
}

/// Whether `port` can name a serial port: `COM1` to `COM256` (any case)
/// on Windows, an absolute device path (`/dev/ttyUSB0`, `/dev/cu.usbserial-1`)
/// elsewhere. Either is accepted on every platform, so a profile can be
/// shared; opening a port of the other kind fails when it is opened.
#[must_use]
pub fn valid_port(port: &str) -> bool {
    let port = port.trim();
    if let Some(path) = port.strip_prefix("/dev/") {
        return !path.is_empty()
            && port.len() <= 256
            && !path
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..")
            && port.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'+')
            });
    }
    com_port(port).is_some()
}

/// `COM3` (any case, `\\.\` in front allowed) as `COM3`; `None` for
/// anything else.
#[must_use]
pub fn com_port(text: &str) -> Option<String> {
    let text = text.trim();
    let text = text.strip_prefix(r"\\.\").unwrap_or(text);
    let digits = text
        .get(..3)
        .filter(|p| p.eq_ignore_ascii_case("com"))
        .and(text.get(3..))?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u16 = digits.parse().ok()?;
    (1..=256).contains(&n).then(|| format!("COM{n}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        for good in [
            "COM1",
            "com12",
            r"\\.\COM3",
            "/dev/ttyUSB0",
            "/dev/cu.usbserial-14",
            "/dev/serial/by-id/usb-FTDI_x-if00-port0",
        ] {
            assert!(valid_port(good), "{good}");
        }
        for bad in [
            "",
            "COM0",
            "COM257",
            "COM03",
            "LPT1",
            "/dev/",
            "/dev/../etc/passwd",
            "/dev/tty S0",
            "ttyUSB0",
            "/tmp/x",
            "/dev//x",
        ] {
            assert!(!valid_port(bad), "{bad}");
        }
        assert_eq!(com_port(r"\\.\com7").as_deref(), Some("COM7"));
    }

    #[test]
    fn settings_parse_and_round_trip() {
        let s = LineSettings::parse("").unwrap();
        assert!(s.is_default());
        assert_eq!(s.to_string(), "9600,8N1,none");
        let s = LineSettings::parse("rtscts 115200 7E1").unwrap();
        assert_eq!(
            (s.speed, s.data_bits, s.parity, s.flow),
            (115_200, 7, Parity::Even, Flow::RtsCts)
        );
        let s = LineSettings::parse("xon-xoff,8N1.5,57600").unwrap();
        assert_eq!((s.stop_bits, s.flow), (StopBits::OneAndHalf, Flow::XonXoff));
        for text in ["9600,8N1,none", "115200,7O2,dsrdtr", "1200,5S1.5,xonxoff"] {
            assert_eq!(LineSettings::parse(text).unwrap().to_string(), text);
        }
        for f in FRAMINGS {
            let mut s = LineSettings::default();
            assert!(s.set_framing(f));
            assert_eq!(s.framing(), f);
        }
        for bad in ["9X1", "10", "5000000", "fast", "8N3", "4N1"] {
            assert_eq!(LineSettings::parse(bad), None, "{bad}");
        }
    }
}
