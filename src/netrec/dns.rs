use std::net::IpAddr;

/// Picks the addresses out of Windows' DNS client's list of answers
/// ("type:  5 example.net;::ffff:93.184.216.34;").
pub fn dns_addrs(s: &str) -> Vec<IpAddr> {
    s.split(';')
        .filter_map(|f| f.trim().parse::<IpAddr>().ok())
        .map(|a| a.to_canonical())
        .collect()
}
