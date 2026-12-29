//! Address helpers: canonical forms, dual-stack mapping, host:port parsing, Happy Eyeballs order, UDP binding.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, ToSocketAddrs};

/// Folds an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to plain IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

pub fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(addr.ip()), addr.port())
}

/// Maps an IPv4 destination to `::ffff:a.b.c.d` for a dual-stack `[::]` socket; IPv6 passes unchanged.
pub fn ensure_ipv6(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0)),
        SocketAddr::V6(_) => addr,
    }
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// In a `loopback-only` build, refuses to open a socket on anything but a loopback address; in every other build it
/// allows all. Call it before each bind.
pub fn check_bind_addr(addr: SocketAddr) -> io::Result<()> {
    if cfg!(feature = "loopback-only") && !canonical_ip(addr.ip()).is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("this is a test build that only listens on loopback addresses, not on {addr}"),
        ));
    }
    Ok(())
}

fn parse_port(text: &str, input: &str) -> io::Result<u16> {
    match text.parse::<u16>() {
        Ok(port) if port != 0 && text.bytes().all(|b| b.is_ascii_digit()) => Ok(port),
        _ => Err(invalid(format!("bad port in {input:?}"))),
    }
}

/// Splits `host[:port]`, `a.b.c.d[:port]`, a bare IPv6 literal or `[v6][:port]`; the host comes back unbracketed.
pub fn parse_host_port(input: &str, default_port: u16) -> io::Result<(String, u16)> {
    let text = input.trim();
    if text.is_empty() {
        return Err(invalid("empty address".to_owned()));
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| invalid(format!("unclosed bracket in {input:?}")))?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(invalid(format!("not an IPv6 literal in {input:?}")));
        }
        let port = match after {
            "" => default_port,
            _ => parse_port(
                after.strip_prefix(':').ok_or_else(|| invalid(format!("junk after bracket in {input:?}")))?,
                input,
            )?,
        };
        return Ok((host.to_owned(), port));
    }
    if text.contains(['[', ']']) || text.contains(char::is_whitespace) {
        return Err(invalid(format!("malformed address {input:?}")));
    }
    match text.matches(':').count() {
        0 => Ok((text.to_owned(), default_port)),
        1 => {
            let (host, port) = text.split_once(':').expect("one colon");
            if host.is_empty() {
                return Err(invalid(format!("missing host in {input:?}")));
            }
            Ok((host.to_owned(), parse_port(port, input)?))
        }
        _ => match text.parse::<Ipv6Addr>() {
            Ok(_) => Ok((text.to_owned(), default_port)),
            Err(_) => Err(invalid(format!("malformed IPv6 address {input:?} (bracket it to add a port)"))),
        },
    }
}

/// RFC 8305 order: canonical, deduplicated, IPv6 first, then alternating families.
pub fn interleave_happy_eyeballs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = Vec::new();
    for addr in addrs.into_iter().map(canonical_addr) {
        if !seen.contains(&addr) {
            seen.push(addr);
        }
    }
    let (mut v6, mut v4): (Vec<_>, Vec<_>) = seen.into_iter().partition(SocketAddr::is_ipv6);
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    v6.reverse();
    v4.reverse();
    loop {
        match (v6.pop(), v4.pop()) {
            (None, None) => return out,
            (a, b) => out.extend(a.into_iter().chain(b)),
        }
    }
}

/// Resolves `host` (an IP literal or a name, A and AAAA) in Happy Eyeballs order.
pub fn resolve_host_port(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![canonical_addr(SocketAddr::new(ip, port))]);
    }
    let addrs = interleave_happy_eyeballs((host, port).to_socket_addrs()?);
    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{host:?} resolved to no address")));
    }
    Ok(addrs)
}

/// Refuses addresses no endpoint can bind to or be reached at: multicast and IPv4 broadcast.
pub fn validate_endpoint_ip(ip: IpAddr) -> io::Result<()> {
    let ip = canonical_ip(ip);
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
    if ip.is_multicast() || broadcast {
        return Err(invalid(format!("{ip} is not a unicast endpoint address")));
    }
    Ok(())
}

/// Returns true iff `ip` is a globally routable unicast IPv6 address (in `2000::/3`, excluding special-purpose blocks).
pub fn is_global_unicast_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }
    let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8;
    let is_benchmarking = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0;
    let is_orchid_v2 = segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020;
    let is_orchid_v1 = segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0010;
    !(is_documentation || is_benchmarking || is_orchid_v2 || is_orchid_v1)
}

#[cfg(any(all(feature = "quic", any(target_os = "linux", windows)), test))]
fn order_stable_before_temporary(mut stable: Vec<Ipv6Addr>, mut temporary: Vec<Ipv6Addr>) -> Vec<Ipv6Addr> {
    stable.sort();
    stable.dedup();
    temporary.sort();
    temporary.dedup();
    temporary.retain(|ip| stable.binary_search(ip).is_err());
    stable.extend(temporary);
    stable
}

#[cfg(any(all(feature = "quic", target_os = "linux"), test))]
fn parse_proc_if_inet6(contents: &str, active_ifaces: Option<&std::collections::HashSet<String>>) -> Vec<Ipv6Addr> {
    const IFA_F_TEMPORARY: u32 = 0x01;
    const IFA_F_OPTIMISTIC: u32 = 0x04;
    const IFA_F_DADFAILED: u32 = 0x08;
    const IFA_F_DEPRECATED: u32 = 0x20;
    const IFA_F_TENTATIVE: u32 = 0x40;
    const IFA_F_UNUSABLE: u32 = IFA_F_OPTIMISTIC | IFA_F_DADFAILED | IFA_F_DEPRECATED | IFA_F_TENTATIVE;

    let mut stable = Vec::new();
    let mut temporary = Vec::new();
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let (Some(addr_hex), Some(_ifindex), Some(_prefix), Some(_scope), Some(flags_hex), Some(iface)) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let Some(ifaces) = active_ifaces
            && !ifaces.contains(iface)
        {
            continue;
        }
        if addr_hex.len() != 32 || !addr_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(bits) = u128::from_str_radix(addr_hex, 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if (flags & IFA_F_UNUSABLE) != 0 {
            continue;
        }
        let ip = Ipv6Addr::from(bits);
        if !is_global_unicast_ipv6(ip) {
            continue;
        }
        if (flags & IFA_F_TEMPORARY) == 0 {
            stable.push(ip);
        } else {
            temporary.push(ip);
        }
    }
    order_stable_before_temporary(stable, temporary)
}

/// Discovers deduplicated global unicast IPv6 addresses on active non-loopback interfaces, preferring stable over temporary.
#[cfg(all(feature = "quic", target_os = "linux"))]
pub fn discover_global_ipv6_addrs() -> Vec<Ipv6Addr> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return Vec::new();
    }
    let mut active_ifaces = std::collections::HashSet::new();
    let mut fallback = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let flags = u64::from(ifa.ifa_flags);
        let up = (flags & (libc::IFF_UP as u64)) != 0;
        let loopback = (flags & (libc::IFF_LOOPBACK as u64)) != 0;
        if up && !loopback {
            if !ifa.ifa_name.is_null()
                && let Ok(name) = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_str()
            {
                active_ifaces.insert(name.to_owned());
            }
            if !ifa.ifa_addr.is_null() {
                let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
                if family == libc::AF_INET6 {
                    let sin6 = unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if is_global_unicast_ipv6(ip) {
                        fallback.push(ip);
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };

    if let Ok(contents) = std::fs::read_to_string("/proc/net/if_inet6") {
        return parse_proc_if_inet6(&contents, Some(&active_ifaces));
    }
    fallback.sort();
    fallback.dedup();
    fallback
}

/// Discovers deduplicated global unicast IPv6 addresses on active non-loopback interfaces, preferring stable over temporary.
#[cfg(all(feature = "quic", unix, not(target_os = "linux")))]
pub fn discover_global_ipv6_addrs() -> Vec<Ipv6Addr> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return Vec::new();
    }
    let mut addrs = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        let flags = u64::from(ifa.ifa_flags);
        let up = (flags & (libc::IFF_UP as u64)) != 0;
        let loopback = (flags & (libc::IFF_LOOPBACK as u64)) != 0;
        if up && !loopback && !ifa.ifa_addr.is_null() {
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            if family == libc::AF_INET6 {
                let sin6 = unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                if is_global_unicast_ipv6(ip) {
                    addrs.push(ip);
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };
    addrs.sort();
    addrs.dedup();
    addrs
}

/// Discovers deduplicated global unicast IPv6 addresses on active non-loopback interfaces, preferring stable over temporary.
#[cfg(all(feature = "quic", windows))]
pub fn discover_global_ipv6_addrs() -> Vec<Ipv6Addr> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
        IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, IpDadStatePreferred, IpSuffixOriginRandom, SOCKADDR_IN6};

    const MAX_RETRIES: usize = 4;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut final_len: u32 = 0;
    let mut succeeded = false;

    for _ in 0..MAX_RETRIES {
        let words = (buf_len as usize).div_ceil(std::mem::size_of::<u64>()).max(1);
        buf.resize(words, 0);
        let Ok(mut out_len) = u32::try_from(buf.len().saturating_mul(std::mem::size_of::<u64>())) else {
            return Vec::new();
        };
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET6),
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut out_len,
            )
        };
        if status == ERROR_SUCCESS {
            final_len = out_len;
            succeeded = true;
            break;
        }
        if status == ERROR_BUFFER_OVERFLOW && out_len > 0 {
            buf_len = out_len;
            continue;
        }
        return Vec::new();
    }
    if !succeeded || (final_len as usize) < std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>() {
        return Vec::new();
    }

    let mut stable = Vec::new();
    let mut temporary = Vec::new();
    let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !adapter.is_null() {
        let entry = unsafe { &*adapter };
        if entry.OperStatus == IfOperStatusUp && entry.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
            let mut unicast = entry.FirstUnicastAddress;
            while !unicast.is_null() {
                let ua = unsafe { &*unicast };
                let sa = ua.Address.lpSockaddr;
                let sa_len = usize::try_from(ua.Address.iSockaddrLength).unwrap_or(0);
                if ua.DadState == IpDadStatePreferred
                    && !sa.is_null()
                    && sa_len >= std::mem::size_of::<SOCKADDR_IN6>()
                {
                    let family = unsafe { (*sa).sa_family };
                    if family == AF_INET6 {
                        let sin6 = unsafe { std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN6>()) };
                        let ip = Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte });
                        if is_global_unicast_ipv6(ip) {
                            if ua.SuffixOrigin == IpSuffixOriginRandom {
                                temporary.push(ip);
                            } else {
                                stable.push(ip);
                            }
                        }
                    }
                }
                unicast = ua.Next;
            }
        }
        adapter = entry.Next;
    }
    order_stable_before_temporary(stable, temporary)
}

/// Discovers deduplicated global unicast IPv6 addresses on active non-loopback interfaces, preferring stable over temporary.
#[cfg(all(feature = "quic", not(any(unix, windows))))]
pub fn discover_global_ipv6_addrs() -> Vec<Ipv6Addr> {
    Vec::new()
}

/// Binds a nonblocking UDP socket: IPv6 is dual-stack (`IPV6_V6ONLY` off); `[::]` falls back to IPv4 without IPv6.
#[cfg(feature = "quic")]
pub fn bind_dual_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    fn bind(domain: Domain, addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if domain == Domain::IPV6 {
            socket.set_only_v6(false)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        Ok(socket.into())
    }

    fn ipv6_unavailable(error: &io::Error) -> bool {
        matches!(error.kind(), io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported)
            || error.raw_os_error() == Some(EAFNOSUPPORT)
    }

    #[cfg(windows)]
    const EAFNOSUPPORT: i32 = 10047;
    #[cfg(not(windows))]
    const EAFNOSUPPORT: i32 = 97;

    check_bind_addr(addr)?;
    match addr {
        SocketAddr::V4(_) => bind(Domain::IPV4, addr),
        SocketAddr::V6(v6) => match bind(Domain::IPV6, addr) {
            Err(error) if v6.ip().is_unspecified() && ipv6_unavailable(&error) => {
                bind(Domain::IPV4, SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), v6.port()))
            }
            result => result,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_a_loopback_only_build_refuses_other_listeners() {
        for text in ["127.0.0.1:0", "127.9.9.9:1", "[::1]:0", "[::ffff:127.0.0.1]:0"] {
            check_bind_addr(sa(text)).unwrap();
        }
        for text in ["0.0.0.0:0", "[::]:0", "192.0.2.7:1", "[2001:db8::1]:1", "[::ffff:0.0.0.0]:0"] {
            assert_eq!(check_bind_addr(sa(text)).is_err(), cfg!(feature = "loopback-only"), "{text}");
        }
        #[cfg(feature = "quic")]
        assert_eq!(bind_dual_udp(sa("0.0.0.0:0")).is_err(), cfg!(feature = "loopback-only"));
    }

    #[test]
    fn canonical_folds_mapped() {
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(canonical_ip(mapped), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(canonical_ip(v6), v6);
        assert_eq!(canonical_addr(sa("[::ffff:192.0.2.10]:4000")), sa("192.0.2.10:4000"));
    }

    #[test]
    fn ensure_ipv6_maps_v4() {
        assert_eq!(ensure_ipv6(sa("192.0.2.7:6112")), sa("[::ffff:192.0.2.7]:6112"));
        assert_eq!(ensure_ipv6(sa("[2001:db8::1]:6112")), sa("[2001:db8::1]:6112"));
        assert_eq!(canonical_addr(ensure_ipv6(sa("192.0.2.7:1"))), sa("192.0.2.7:1"));
    }

    #[test]
    fn parses_host_port_forms() {
        let ok = |input: &str| parse_host_port(input, 6112).unwrap();
        assert_eq!(ok("::1"), ("::1".into(), 6112));
        assert_eq!(ok("2001:db8::1"), ("2001:db8::1".into(), 6112));
        assert_eq!(ok("[::1]"), ("::1".into(), 6112));
        assert_eq!(ok("[::1]:4000"), ("::1".into(), 4000));
        assert_eq!(ok("[2001:db8::1]:65535"), ("2001:db8::1".into(), 65535));
        assert_eq!(ok("192.0.2.7"), ("192.0.2.7".into(), 6112));
        assert_eq!(ok("192.0.2.7:4000"), ("192.0.2.7".into(), 4000));
        assert_eq!(ok("realm.example.org"), ("realm.example.org".into(), 6112));
        assert_eq!(ok(" realm.example.org:6200 "), ("realm.example.org".into(), 6200));
    }

    #[test]
    fn rejects_malformed_host_port() {
        for bad in [
            "",
            "   ",
            "[::1",
            "[::1]x",
            "[::1]:",
            "[::1]:0",
            "[::1]:65536",
            "[::1]:+80",
            "[not-v6]:80",
            "[192.0.2.7]:80",
            "::1]",
            "host:",
            ":4000",
            "host:port",
            "host:-1",
            "a b:1",
            "1:2:3:4:5:6:7:8:9",
            "2001:db8::1::2",
        ] {
            assert!(parse_host_port(bad, 6112).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn happy_eyeballs_interleaves_and_dedups() {
        let order = interleave_happy_eyeballs([
            sa("192.0.2.1:1"),
            sa("[2001:db8::1]:1"),
            sa("192.0.2.2:1"),
            sa("[::ffff:192.0.2.1]:1"),
            sa("[2001:db8::2]:1"),
            sa("[2001:db8::3]:1"),
            sa("[2001:db8::1]:1"),
        ]);
        assert_eq!(
            order,
            vec![
                sa("[2001:db8::1]:1"),
                sa("192.0.2.1:1"),
                sa("[2001:db8::2]:1"),
                sa("192.0.2.2:1"),
                sa("[2001:db8::3]:1"),
            ]
        );
        assert_eq!(interleave_happy_eyeballs([sa("192.0.2.1:1")]), vec![sa("192.0.2.1:1")]);
        assert!(interleave_happy_eyeballs([]).is_empty());
    }

    #[test]
    fn resolves_literals_without_lookup() {
        assert_eq!(resolve_host_port("::ffff:127.0.0.1", 9).unwrap(), vec![sa("127.0.0.1:9")]);
        assert_eq!(resolve_host_port("::1", 9).unwrap(), vec![sa("[::1]:9")]);
        assert!(!resolve_host_port("localhost", 9).unwrap().is_empty());
    }

    #[test]
    fn endpoint_ip_validation() {
        assert!(validate_endpoint_ip(Ipv4Addr::new(224, 0, 0, 1).into()).is_err());
        for bad in ["255.255.255.255", "ff02::1", "::ffff:255.255.255.255"] {
            assert!(validate_endpoint_ip(bad.parse().unwrap()).is_err(), "{bad}");
        }
        for good in ["0.0.0.0", "::", "127.0.0.1", "2001:db8::1", "192.0.2.255"] {
            assert!(validate_endpoint_ip(good.parse().unwrap()).is_ok(), "{good}");
        }
    }

    #[cfg(feature = "quic")]
    #[test]
    #[cfg_attr(feature = "loopback-only", ignore = "binds the wildcard address")]
    fn binds_dual_stack() {
        let socket = bind_dual_udp(sa("[::]:0")).unwrap();
        let local = socket.local_addr().unwrap();
        assert_ne!(local.port(), 0);
        let v4 = bind_dual_udp(sa("127.0.0.1:0")).unwrap();
        assert!(v4.local_addr().unwrap().is_ipv4());
        if local.is_ipv6() {
            let target = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), local.port());
            v4.send_to(b"ping", target).unwrap();
            let mut buf = [0; 8];
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let (n, from) = socket.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"ping");
            assert_eq!(canonical_addr(from), v4.local_addr().unwrap());
        }
    }

    #[test]
    fn global_unicast_ipv6_filtering() {
        for valid in [
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2400:cb00::1",
            "2000::1",
            "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:2:1::1",
            "2001:30::1",
            "2001:200::1",
        ] {
            assert!(is_global_unicast_ipv6(valid.parse().unwrap()), "{valid} must be global unicast");
        }
        for rejected in [
            "::",
            "::1",
            "::ffff:192.0.2.1",
            "fe80::1",
            "febf::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "ff0e::1",
            "fec0::1",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "2001:2::1",
            "2001:2:0:ffff::1",
            "2001:10::1",
            "2001:1f:ffff::1",
            "2001:20::1",
            "2001:2f:ffff::1",
        ] {
            assert!(!is_global_unicast_ipv6(rejected.parse().unwrap()), "{rejected} must be excluded");
        }
    }

    #[cfg(feature = "quic")]
    #[test]
    fn discover_global_ipv6_returns_unique_global_addrs() {
        let addrs = discover_global_ipv6_addrs();
        let mut seen = std::collections::HashSet::with_capacity(addrs.len());
        for ip in addrs {
            assert!(is_global_unicast_ipv6(ip), "{ip} must be global unicast");
            assert!(seen.insert(ip), "{ip} must be unique");
        }
    }

    #[test]
    fn parse_proc_if_inet6_filters_unusable_and_prioritizes_stable_over_temporary() {
        let proc_data = "\
00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000000000000000001 02 40 20 80     eth0
fd123456789a00000000000000000001 02 40 00 80     eth0
20010db8000000000000000000000001 02 40 00 80     eth0
20014860000000000000000000000001 02 40 00 01     eth0
20014860000000000000000000000002 02 40 00 21     eth0
20014860000000000000000000000003 02 40 00 20     eth0
20014860000000000000000000000004 02 40 00 40     eth0
20014860000000000000000000000005 02 40 00 08     eth0
20014860000000000000000000000006 02 40 00 04     eth0
26064700000000000000000000000002 02 40 00 00     eth0
26064700000000000000000000000001 02 40 00 80     eth0
26064700000000000000000000000001 03 40 00 01     eth1
26064700000000000000000000000003 03 40 00 800    eth1
20014860000000000000000000000001 03 40 00 01     eth1
2400cb00000000000000000000000001 04 40 00 00     down0
2400cb00000000000000000000000002 01 40 00 80       lo
malformed line
20014860 02 40 00 00 eth0
";
        let active = std::collections::HashSet::from(["eth0".to_owned(), "eth1".to_owned()]);
        let addrs = parse_proc_if_inet6(proc_data, Some(&active));
        assert_eq!(
            addrs,
            vec![
                "2606:4700::1".parse::<Ipv6Addr>().unwrap(),
                "2606:4700::2".parse::<Ipv6Addr>().unwrap(),
                "2606:4700::3".parse::<Ipv6Addr>().unwrap(),
                "2001:4860::1".parse::<Ipv6Addr>().unwrap(),
            ]
        );

        let all_ifaces = parse_proc_if_inet6(proc_data, None);
        assert_eq!(
            all_ifaces,
            vec![
                "2400:cb00::1".parse::<Ipv6Addr>().unwrap(),
                "2400:cb00::2".parse::<Ipv6Addr>().unwrap(),
                "2606:4700::1".parse::<Ipv6Addr>().unwrap(),
                "2606:4700::2".parse::<Ipv6Addr>().unwrap(),
                "2606:4700::3".parse::<Ipv6Addr>().unwrap(),
                "2001:4860::1".parse::<Ipv6Addr>().unwrap(),
            ]
        );
    }
}
