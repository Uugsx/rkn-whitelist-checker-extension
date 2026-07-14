/**
 * High-Performance IP Lookup Engine
 * Implements highly optimized CIDR range conversions and binary search checks.
 * Supports both IPv4 (using 32-bit unsigned numbers) and IPv6 (using 128-bit BigInts).
 */

// Helper to convert IPv4 string to 32-bit unsigned integer
function ip4ToNum(ip) {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  
  let num = 0;
  for (let i = 0; i < 4; i++) {
    const val = parseInt(parts[i], 10);
    if (isNaN(val) || val < 0 || val > 255) return null;
    num = (num * 256) + val;
  }
  return num >>> 0; // Ensure unsigned 32-bit
}

// Helper to convert IPv6 string to 128-bit BigInt
function ip6ToBigInt(ip) {
  let cleanIp = ip.trim().toLowerCase();
  
  // Handle double colon expansion
  if (cleanIp.includes('::')) {
    const parts = cleanIp.split('::');
    if (parts.length > 2) return null; // Invalid double-colon count
    
    const left = parts[0] ? parts[0].split(':') : [];
    const right = parts[1] ? parts[1].split(':') : [];
    
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    
    const middle = Array(missing).fill('0');
    cleanIp = [...left, ...middle, ...right].join(':');
  }
  
  const segments = cleanIp.split(':');
  if (segments.length !== 8) return null;
  
  let result = 0n;
  for (let i = 0; i < 8; i++) {
    const part = segments[i];
    if (part.length === 0 || part.length > 4) return null;
    const val = parseInt(part, 16);
    if (isNaN(val) || val < 0 || val > 0xffff) return null;
    result = (result << 16n) + BigInt(val);
  }
  return result;
}

// Check if string is a valid IPv4
function isIPv4(ip) {
  const clean = ip.trim();
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(clean)) return false;
  return ip4ToNum(clean) !== null;
}

// Check if string is a valid IPv6
function isIPv6(ip) {
  const clean = ip.trim();
  if (!clean.includes(':')) return false;
  try {
    return ip6ToBigInt(clean) !== null;
  } catch (e) {
    return false;
  }
}

// Parse IPv4 CIDR notation to numeric range [start, end]
function parseIp4Cidr(cidr) {
  const parts = cidr.trim().split('/');
  const ipStr = parts[0];
  const maskLength = parts[1] !== undefined ? parseInt(parts[1], 10) : 32;
  
  if (isNaN(maskLength) || maskLength < 0 || maskLength > 32) return null;
  
  const ipNum = ip4ToNum(ipStr);
  if (ipNum === null) return null;
  
  const mask = maskLength === 0 ? 0 : (0xffffffff << (32 - maskLength)) >>> 0;
  const start = (ipNum & mask) >>> 0;
  const end = (start + (maskLength === 32 ? 0 : Math.pow(2, 32 - maskLength) - 1)) >>> 0;
  
  return { start, end, cidr: cidr.trim() };
}

// Parse IPv6 CIDR notation to BigInt range [start, end]
function parseIp6Cidr(cidr) {
  const parts = cidr.trim().split('/');
  const ipStr = parts[0];
  const maskLength = parts[1] !== undefined ? parseInt(parts[1], 10) : 128;
  
  if (isNaN(maskLength) || maskLength < 0 || maskLength > 128) return null;
  
  const ipBig = ip6ToBigInt(ipStr);
  if (ipBig === null) return null;
  
  const maxVal = (1n << 128n) - 1n;
  const mask = maskLength === 0 ? 0n : maxVal ^ ((1n << (128n - BigInt(maskLength))) - 1n);
  const start = ipBig & mask;
  const end = start + ((1n << (128n - BigInt(maskLength))) - 1n);
  
  return { start, end, cidr: cidr.trim() };
}

// Compile a plain text list of CIDRs into sorted range items
function compileCidrList(text) {
  const lines = text.split('\n');
  const ip4Ranges = [];
  const ip6Ranges = [];
  
  for (let line of lines) {
    line = line.trim();
    // Skip empty lines or comments
    if (!line || line.startsWith('#') || line.startsWith('//') || line.startsWith(';')) {
      continue;
    }
    
    // Check if IPv6 or IPv4
    if (line.includes(':')) {
      const range = parseIp6Cidr(line);
      if (range) ip6Ranges.push(range);
    } else {
      // Could be single IP or CIDR range
      const range = parseIp4Cidr(line);
      if (range) ip4Ranges.push(range);
    }
  }
  
  // Sort ranges by start in ascending order.
  // Secondary sort: end in descending order (larger ranges first).
  ip4Ranges.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    return b.end - a.end;
  });
  ip6Ranges.sort((a, b) => {
    if (a.start < b.start) return -1;
    if (a.start > b.start) return 1;
    return a.end > b.end ? -1 : a.end < b.end ? 1 : 0;
  });
  
  // Filter out redundant enclosed ranges
  const filteredIp4 = [];
  let maxEndV4 = -1;
  for (const r of ip4Ranges) {
    if (r.end > maxEndV4) {
      filteredIp4.push(r);
      maxEndV4 = r.end;
    }
  }
  
  const filteredIp6 = [];
  let maxEndV6 = -1n;
  for (const r of ip6Ranges) {
    if (r.end > maxEndV6) {
      filteredIp6.push(r);
      maxEndV6 = r.end;
    }
  }
  
  return { ip4Ranges: filteredIp4, ip6Ranges: filteredIp6 };
}

// Binary search implementation on disjoint ranges
function findMatchingRange(ranges, ipNum, isV6 = false) {
  if (!ranges || ranges.length === 0) return null;
  
  let low = 0;
  let high = ranges.length - 1;
  let ans = -1;
  
  while (low <= high) {
    const mid = (low + high) >> 1;
    const midStart = ranges[mid].start;
    
    if (midStart <= ipNum) {
      ans = mid;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  
  if (ans === -1) return null;
  
  const range = ranges[ans];
  if (ipNum <= range.end) {
    return range;
  }
  
  return null;
}

// Main Checker API
const IpLookupEngine = {
  isIPv4,
  isIPv6,
  ip4ToNum,
  ip6ToBigInt,
  parseIp4Cidr,
  parseIp6Cidr,
  compileCidrList,
  findMatchingRange,
  
  // Lookup function that parses an IP and matches it against lists
  checkIP(ipStr, databases) {
    const ip = ipStr.trim();
    let version = 4;
    let value = null;
    
    if (isIPv4(ip)) {
      version = 4;
      value = ip4ToNum(ip);
    } else if (isIPv6(ip)) {
      version = 6;
      value = ip6ToBigInt(ip);
    } else {
      return { isValid: false, error: 'Неверный формат IP-адреса' };
    }
    
    const results = {
      isValid: true,
      ip: ip,
      version: version,
      matched: false,
      category: 'direct', // direct, whitelist, blocked, blocked-community
      matchedCidr: null,
      source: null
    };
    
    // Order of checks: Whitelist FIRST (if whitelisted, it's direct/allowed)
    // Then blocked, then blocked-community.
    
    // 1. Whitelist Check
    const whitelistDb = databases.whitelist;
    if (whitelistDb) {
      const ranges = version === 4 ? whitelistDb.ip4Ranges : whitelistDb.ip6Ranges;
      const match = findMatchingRange(ranges, value, version === 6);
      if (match) {
        results.matched = true;
        results.category = 'whitelist';
        results.matchedCidr = match.cidr;
        results.source = 'Вайтлист РФ (ru-whitelist)';
        return results;
      }
    }
    
    // 2. Blocked Check
    const blockedDb = databases.blocked;
    if (blockedDb) {
      const ranges = version === 4 ? blockedDb.ip4Ranges : blockedDb.ip6Ranges;
      const match = findMatchingRange(ranges, value, version === 6);
      if (match) {
        results.matched = true;
        results.category = 'blocked';
        results.matchedCidr = match.cidr;
        results.source = 'Реестр РКН (ru-blocked)';
        return results;
      }
    }
    
    // 3. Blocked Community Check
    const communityDb = databases.community;
    if (communityDb) {
      const ranges = version === 4 ? communityDb.ip4Ranges : communityDb.ip6Ranges;
      const match = findMatchingRange(ranges, value, version === 6);
      if (match) {
        results.matched = true;
        results.category = 'blocked-community';
        results.matchedCidr = match.cidr;
        results.source = 'Блокировки комьюнити (ru-blocked-community)';
        return results;
      }
    }
    
    return results;
  }
};

// Export to window for browser use, or module.exports for node if needed
if (typeof window !== 'undefined') {
  window.IpLookupEngine = IpLookupEngine;
} else if (typeof module !== 'undefined') {
  module.exports = IpLookupEngine;
}
