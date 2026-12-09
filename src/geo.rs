//! Client geolocation detection via Cloudflare speed-test response headers and
//! regional default colo selection.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use hyper::HeaderMap;
use rustls::ClientConfig;

use crate::http::{extract_cf_colo, head_https_headers, parse_cf_ray_colo};
use crate::{parse_colos, CF_PROBE_PATH, CF_SPEED_HOST, DEFAULT_COLOS};

const GEO_TIMEOUT: Duration = Duration::from_secs(3);

const EAST_ASIA_COLOS: &str = "NRT,KIX,FUK,ICN,HKG,TPE,SIN,SJC,LAX,SEA";
const SE_ASIA_COLOS: &str = "SIN,KUL,BKK,HKG,TPE,NRT,SYD,SJC";
const SOUTH_ASIA_COLOS: &str = "BOM,DEL,MAA,BLR,SIN,DXB,FRA";
const OTHER_ASIA_COLOS: &str = "HKG,NRT,SIN,ICN,TPE,BOM,DXB";
const CENTRAL_EU_COLOS: &str = "VIE,FRA,ZRH,MUC,PRG,WAW,MXP,AMS,BUD,STR";
const WEST_EU_COLOS: &str = "LHR,AMS,CDG,FRA,MAD,DUB,ARN,CPH,BRU,ZRH";
const OTHER_EU_COLOS: &str = "FRA,AMS,LHR,CDG,VIE,ZRH,WAW,ARN,MXP,MAD";
const US_WEST_COLOS: &str = "SJC,LAX,SEA,YVR,PHX,DEN,LAS,DFW,ORD";
const US_EAST_COLOS: &str = "IAD,EWR,JFK,ORD,BOS,YYZ,MIA,ATL,DFW";
const LATAM_COLOS: &str = "GRU,GIG,EZE,SCL,BOG,MEX,MIA,DFW";
const OCEANIA_COLOS: &str = "SYD,MEL,BNE,PER,AKL,SIN,LAX";
const MIDDLE_EAST_COLOS: &str = "DXB,DOH,TLV,IST,BAH,FRA,BOM,SIN";
const AFRICA_COLOS: &str = "JNB,CPT,CAI,NBO,LOS,MAD,MRS,FRA,LHR";

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClientGeo {
    pub country: Option<String>,
    pub city: Option<String>,
    pub colo: Option<String>,
    pub timezone: Option<String>,
    pub longitude: Option<f64>,
}

impl ClientGeo {
    pub fn describe(&self) -> String {
        let loc = match (&self.city, &self.country) {
            (Some(city), Some(cc)) => format!("{city}, {cc}"),
            (None, Some(cc)) => cc.clone(),
            (Some(city), None) => city.clone(),
            (None, None) => "unknown".to_string(),
        };
        match &self.colo {
            Some(colo) => format!("{loc} ({colo})"),
            None => loc,
        }
    }
}

/// Detects the client's approximate geolocation and nearest Cloudflare edge
/// using a lightweight `HEAD` request to `speed.cloudflare.com`.
pub async fn detect_client_geo(
    ipv6: bool,
    tls_config: Arc<ClientConfig>,
) -> Result<ClientGeo, String> {
    let headers = head_https_headers(
        CF_SPEED_HOST,
        CF_PROBE_PATH,
        ipv6,
        tls_config,
        GEO_TIMEOUT,
    )
    .await?;
    Ok(parse_cf_geo(&headers))
}

/// Parses geolocation metadata from Cloudflare's `speed.cloudflare.com`
/// response headers.
pub fn parse_cf_geo(headers: &HeaderMap) -> ClientGeo {
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };

    let country = get("country").map(|c| c.to_ascii_uppercase());
    let city = get("city").map(|c| percent_decode(&c));
    let colo = get("colo")
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(|s| s.to_ascii_uppercase())
        .or_else(|| extract_cf_colo(headers))
        .or_else(|| get("cf-ray").and_then(|v| parse_cf_ray_colo(&v)));
    let timezone = get("timezone");
    let longitude = get("longitude").and_then(|s| s.parse::<f64>().ok());

    ClientGeo {
        country,
        city,
        colo,
        timezone,
        longitude,
    }
}

/// Percent-decodes UTF-8 HTTP header values such as Cloudflare's `city` header
/// (e.g. `"Z%C3%BCrich"` -> `"Zürich"`). Malformed sequences or non-UTF-8 bytes
/// are preserved as-is.
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) =
                (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Returns a sensible regional default colo set for the client's location,
/// always including the client's own detected edge colo when known.
/// Returns an empty set (allowing all colos) if the region cannot be mapped.
pub fn colos_for_geo(geo: &ClientGeo) -> HashSet<String> {
    let base_spec = match geo.country.as_deref() {
        Some("CN" | "HK" | "MO" | "TW") => Some(DEFAULT_COLOS),
        Some("JP" | "KR") => Some(EAST_ASIA_COLOS),
        Some(
            "SG" | "MY" | "TH" | "VN" | "ID" | "PH" | "KH" | "LA" | "MM" | "BN",
        ) => Some(SE_ASIA_COLOS),
        Some("IN" | "PK" | "BD" | "LK" | "NP") => Some(SOUTH_ASIA_COLOS),
        Some(
            "AT" | "DE" | "CH" | "CZ" | "SK" | "HU" | "PL" | "SI" | "HR" | "IT"
            | "LI",
        ) => Some(CENTRAL_EU_COLOS),
        Some(
            "GB" | "IE" | "FR" | "NL" | "BE" | "LU" | "ES" | "PT" | "DK" | "SE"
            | "NO" | "FI" | "IS",
        ) => Some(WEST_EU_COLOS),
        Some(
            "RO" | "BG" | "GR" | "RS" | "UA" | "EE" | "LV" | "LT" | "MD" | "BY"
            | "AL" | "MK" | "BA" | "ME" | "CY" | "MT",
        ) => Some(OTHER_EU_COLOS),
        Some("US" | "CA") => {
            if is_north_america_west(geo) {
                Some(US_WEST_COLOS)
            } else {
                Some(US_EAST_COLOS)
            }
        }
        Some(
            "MX" | "BR" | "AR" | "CL" | "CO" | "PE" | "VE" | "EC" | "UY" | "PY"
            | "BO" | "CR" | "PA" | "DO" | "GT",
        ) => Some(LATAM_COLOS),
        Some("AU" | "NZ") => Some(OCEANIA_COLOS),
        Some(
            "AE" | "SA" | "IL" | "QA" | "BH" | "KW" | "OM" | "JO" | "LB" | "TR",
        ) => Some(MIDDLE_EAST_COLOS),
        Some("ZA" | "EG" | "KE" | "NG" | "MA" | "TN" | "DZ" | "GH" | "ET") => {
            Some(AFRICA_COLOS)
        }
        _ => fallback_by_timezone(geo.timezone.as_deref()),
    };

    let Some(spec) = base_spec else {
        return HashSet::new();
    };

    let mut set = parse_colos(spec);
    if let Some(colo) = &geo.colo {
        set.insert(colo.to_ascii_uppercase());
    }
    set
}

fn is_north_america_west(geo: &ClientGeo) -> bool {
    if let Some(lon) = geo.longitude {
        return lon < -100.0;
    }
    matches!(
        geo.timezone.as_deref(),
        Some(
            "America/Los_Angeles"
                | "America/Vancouver"
                | "America/Denver"
                | "America/Phoenix"
                | "America/Anchorage"
                | "America/Edmonton"
                | "America/Boise"
                | "America/Tijuana"
        )
    )
}

fn fallback_by_timezone(tz: Option<&str>) -> Option<&'static str> {
    let tz = tz?;
    if tz.starts_with("Europe/") {
        Some(OTHER_EU_COLOS)
    } else if tz.starts_with("Asia/") {
        Some(OTHER_ASIA_COLOS)
    } else if tz.starts_with("America/") {
        Some(LATAM_COLOS)
    } else if tz.starts_with("Australia/") || tz.starts_with("Pacific/") {
        Some(OCEANIA_COLOS)
    } else if tz.starts_with("Africa/") {
        Some(AFRICA_COLOS)
    } else {
        None
    }
}

/// Formats a colo set deterministically as a sorted comma-separated string.
pub fn format_colos(colos: &HashSet<String>) -> String {
    if colos.is_empty() {
        return "all".to_string();
    }
    let mut items: Vec<&str> = colos.iter().map(String::as_str).collect();
    items.sort_unstable();
    items.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    #[test]
    fn parse_cf_geo_extracts_headers() {
        let mut h = HeaderMap::new();
        h.insert("country", HeaderValue::from_static("AT"));
        h.insert("city", HeaderValue::from_static("Vienna"));
        h.insert("colo", HeaderValue::from_static("VIE"));
        h.insert("timezone", HeaderValue::from_static("Europe/Vienna"));
        h.insert("longitude", HeaderValue::from_static("16.37208"));

        let geo = parse_cf_geo(&h);
        assert_eq!(geo.country.as_deref(), Some("AT"));
        assert_eq!(geo.city.as_deref(), Some("Vienna"));
        assert_eq!(geo.colo.as_deref(), Some("VIE"));
        assert_eq!(geo.timezone.as_deref(), Some("Europe/Vienna"));
        assert!((geo.longitude.unwrap() - 16.37208).abs() < 1e-6);

        let mut encoded = HeaderMap::new();
        encoded.insert("city", HeaderValue::from_static("Z%C3%BCrich"));
        encoded.insert("country", HeaderValue::from_static("CH"));
        let zrh = parse_cf_geo(&encoded);
        assert_eq!(zrh.city.as_deref(), Some("Zürich"));
        assert_eq!(zrh.describe(), "Zürich, CH");

        assert_eq!(percent_decode("S%C3%A3o%20Paulo"), "São Paulo");
        assert_eq!(percent_decode("100%25%ZZ%2"), "100%%ZZ%2");
    }

    #[test]
    fn colos_for_geo_selects_regional_defaults_and_includes_edge() {
        let vienna = ClientGeo {
            country: Some("AT".to_string()),
            colo: Some("FRA".to_string()),
            ..Default::default()
        };
        let eu = colos_for_geo(&vienna);
        assert!(eu.contains("VIE"));
        assert!(eu.contains("FRA"));
        assert!(eu.contains("ZRH"));
        assert!(!eu.contains("HKG"));

        let china = ClientGeo {
            country: Some("CN".to_string()),
            colo: Some("SJC".to_string()),
            ..Default::default()
        };
        let cn = colos_for_geo(&china);
        assert!(cn.contains("HKG"));
        assert!(cn.contains("NRT"));
        assert!(cn.contains("SJC"));

        let us_west = ClientGeo {
            country: Some("US".to_string()),
            longitude: Some(-122.4),
            ..Default::default()
        };
        let usw = colos_for_geo(&us_west);
        assert!(usw.contains("SJC"));
        assert!(usw.contains("SEA"));

        let us_east = ClientGeo {
            country: Some("US".to_string()),
            longitude: Some(-74.0),
            ..Default::default()
        };
        let useast = colos_for_geo(&us_east);
        assert!(useast.contains("IAD"));
        assert!(useast.contains("EWR"));

        // Unknown geo falls back to allowing all colos.
        assert!(colos_for_geo(&ClientGeo::default()).is_empty());
    }
}
