//! Built-in Cloudflare public-VIP CIDRs and stratified random IP sampling.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rand::seq::SliceRandom;
use rand::Rng;

/// Built-in public-VIP Cloudflare IPv4 CIDRs (last verified 2026-12-09).
///
/// Derived from Cloudflare's official IPv4 list with known non-VIP egress and
/// Spectrum blocks excluded (`104.22.0.0/15`, `162.158.0.0/16`,
/// `172.65.0.0/16`, `172.68.0.0/14`).
///
/// Manual refresh:
/// 1. Run `curl -fsSL https://www.cloudflare.com/ips-v4`
/// 2. Diff against this list, splitting any supernet that contains the
///    excluded non-VIP blocks above:
///    - `104.16.0.0/13` - `104.22.0.0/15` => `104.16.0.0/14`, `104.20.0.0/15`
///    - `162.158.0.0/15` - `162.158.0.0/16` => `162.159.0.0/16`
///    - `172.64.0.0/13` - `172.65.0.0/16` - `172.68.0.0/14`
///      => `172.64.0.0/16`, `172.66.0.0/15`
pub const CF_IPV4_CIDRS: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.159.0.0/16",
    "104.16.0.0/14",
    "104.20.0.0/15",
    "104.24.0.0/14",
    "172.64.0.0/16",
    "172.66.0.0/15",
    "131.0.72.0/22",
];

/// Built-in active Cloudflare anycast HTTPS edge IPv6 CIDRs (last verified
/// 2026-12-09).
///
/// Cloudflare's official `/ips-v6` list publishes coarse RIR supernets (`/32`
/// and `/29` — over 900k `/48` blocks), of which only a small fraction route
/// public CDN edge VIPs. These sub-prefixes keep `-6` sampling on live edge
/// blocks.
///
/// Manual refresh:
/// 1. Run `curl -fsSL https://www.cloudflare.com/ips-v6` to check for added or
///    removed supernets.
/// 2. Verify active edge sub-prefixes remain inside those supernets (or probe
///    newly announced edge prefixes).
pub const CF_IPV6_CIDRS: &[&str] = &[
    "2400:cb00:2049::/48",
    "2606:4700::/44",
    "2606:4700:10::/48",
    "2606:4700:a0::/45",
    "2606:4700:d0::/47",
    "2606:4700:130::/48",
    "2606:4700:3000::/43",
    "2606:4700:3020::/44",
    "2606:4700:3030::/45",
    "2606:4700:3038::/47",
    "2803:f800:50::/47",
    "2a06:98c1:50::/47",
    "2a06:98c1:58::/48",
    "2a06:98c1:3100::/44",
    "2a06:98c1:3120::/46",
];

/// Returns the built-in Cloudflare public-VIP CIDRs for IPv4 or IPv6.
pub fn cf_cidrs(ipv6: bool) -> Vec<IpNet> {
    let raw = if ipv6 { CF_IPV6_CIDRS } else { CF_IPV4_CIDRS };
    raw.iter()
        .map(|s| s.parse::<IpNet>().expect("valid built-in CIDR").trunc())
        .collect()
}

/// Proportionally allocates `target_samples` across `cidrs` (minimum 1 per
/// CIDR) using routing-block counts (`/24` for IPv4, `/48` for IPv6), then
/// performs stratified random sampling (striping + random block & host) and
/// shuffles the resulting IP list.
pub fn sample_ips(
    cidrs: &[IpNet],
    target_samples: usize,
    rng: &mut impl Rng,
) -> Vec<IpAddr> {
    if cidrs.is_empty() || target_samples == 0 {
        return Vec::new();
    }

    let allocs = allocate_samples(cidrs, target_samples);
    let total: usize = allocs.iter().sum();
    let mut ips = Vec::with_capacity(total);

    for (cidr, &count) in cidrs.iter().zip(&allocs) {
        match cidr {
            IpNet::V4(net) => sample_v4(*net, count, rng, &mut ips),
            IpNet::V6(net) => sample_v6(*net, count, rng, &mut ips),
        }
    }

    ips.shuffle(rng);
    ips
}

fn block_weight_and_cap(cidr: &IpNet) -> (u128, u128) {
    match cidr {
        IpNet::V4(net) => {
            let p = net.prefix_len();
            if p <= 24 {
                let blocks = 1u128 << (24 - p);
                (blocks, blocks)
            } else if p == 32 {
                (1, 1)
            } else if p == 31 {
                (1, 2)
            } else {
                let usable = (1u128 << (32 - p)) - 2;
                (1, usable.max(1))
            }
        }
        IpNet::V6(net) => {
            let p = net.prefix_len();
            if p == 128 {
                (1, 1)
            } else if p <= 48 {
                let weight = 1u128 << (48 - p);
                let cap = 1u128 << (64 - p);
                (weight, cap)
            } else {
                let shift = (128 - p).min(64);
                (1, 1u128 << shift)
            }
        }
    }
}

fn allocate_samples(cidrs: &[IpNet], target_samples: usize) -> Vec<usize> {
    let n = cidrs.len();
    let mut alloc = vec![1usize; n];
    if n >= target_samples {
        return alloc;
    }

    let weights_and_caps: Vec<(u128, u128)> =
        cidrs.iter().map(block_weight_and_cap).collect();
    let mut avail: Vec<u128> = weights_and_caps
        .iter()
        .map(|&(_, cap)| cap.saturating_sub(1))
        .collect();
    let mut remaining = (target_samples - n) as u128;

    while remaining > 0 {
        let total_weight: u128 = weights_and_caps
            .iter()
            .zip(&avail)
            .filter(|&(_, &a)| a > 0)
            .map(|(&(w, _), _)| w)
            .sum();
        if total_weight == 0 {
            break;
        }

        let mut added_any = 0u128;
        let mut remainders: Vec<(usize, u128, u128)> = Vec::new();
        for i in 0..n {
            if avail[i] == 0 {
                continue;
            }
            let w = weights_and_caps[i].0;
            let num = remaining * w;
            let share = (num / total_weight).min(avail[i]);
            let rem = num % total_weight;
            if share > 0 {
                alloc[i] += share as usize;
                avail[i] -= share;
                added_any += share;
            }
            if avail[i] > 0 {
                remainders.push((i, rem, w));
            }
        }
        remaining -= added_any;

        if remaining == 0 {
            break;
        }

        remainders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
        let mut gave_remainder = false;
        for (idx, _, _) in remainders {
            if remaining == 0 {
                break;
            }
            if avail[idx] > 0 {
                alloc[idx] += 1;
                avail[idx] -= 1;
                remaining -= 1;
                gave_remainder = true;
            }
        }
        if !gave_remainder && added_any == 0 {
            break;
        }
    }

    alloc
}

fn sample_v4(
    net: Ipv4Net,
    count: usize,
    rng: &mut impl Rng,
    out: &mut Vec<IpAddr>,
) {
    let prefix = net.prefix_len();
    let base = u32::from(net.network());

    if prefix == 32 {
        out.push(IpAddr::V4(Ipv4Addr::from(base)));
        return;
    }

    if prefix <= 24 {
        let num_blocks = 1u64 << (24 - prefix);
        let k = count as u64;
        for s in 0..k {
            let lo = (s * num_blocks) / k;
            let hi = (((s + 1) * num_blocks) / k).max(lo + 1).min(num_blocks);
            let block = rng.gen_range(lo..hi) as u32;
            let host = rng.gen_range(1u32..=254);
            let addr = base | (block << 8) | host;
            out.push(IpAddr::V4(Ipv4Addr::from(addr)));
        }
        return;
    }

    // Small IPv4 subnets (/25 .. /31)
    let (host_start, host_count) = if prefix == 31 {
        (0u64, 2u64)
    } else {
        (1u64, (1u64 << (32 - prefix)) - 2)
    };
    let k = (count as u64).min(host_count);
    for s in 0..k {
        let lo = (s * host_count) / k;
        let hi = (((s + 1) * host_count) / k).max(lo + 1).min(host_count);
        let offset = host_start + rng.gen_range(lo..hi);
        out.push(IpAddr::V4(Ipv4Addr::from(base | (offset as u32))));
    }
}

fn sample_v6(
    net: Ipv6Net,
    count: usize,
    rng: &mut impl Rng,
    out: &mut Vec<IpAddr>,
) {
    let prefix = net.prefix_len();
    let base = u128::from(net.network());

    if prefix == 128 {
        out.push(IpAddr::V6(Ipv6Addr::from(base)));
        return;
    }

    if prefix <= 64 {
        let num_subnets = 1u128 << (64 - prefix);
        let k = count as u128;
        for s in 0..k {
            let lo = (s * num_subnets) / k;
            let hi = (((s + 1) * num_subnets) / k).max(lo + 1).min(num_subnets);
            let subnet = rng.gen_range(lo..hi);
            let host = rng.gen_range(1u64..=u64::MAX) as u128;
            let addr = base | (subnet << 64) | host;
            out.push(IpAddr::V6(Ipv6Addr::from(addr)));
        }
        return;
    }

    // Smaller IPv6 subnets (/65 .. /127)
    let host_bits = 128 - prefix;
    let host_mask: u128 = (1u128 << host_bits) - 1;
    for _ in 0..count {
        let host = rng.gen_range(1u128..=host_mask);
        out.push(IpAddr::V6(Ipv6Addr::from(base | host)));
    }
}
