/**
 * Deterministic Indicator of Compromise (IOC) Parser
 * 
 * This module provides pure functions to refang defanged text and extract
 * various types of IOCs:
 * - IPv4 addresses (with internal vs external tagging)
 * - IPv6 addresses (with internal vs external tagging, requiring hex digits)
 * - Domains (filtering out file names and version strings)
 * - URLs (refanged, auto-extracting hostnames as domains/IPs)
 * - Email addresses
 * - Cryptographic hashes (MD5, SHA1, SHA256) with whole-token matching
 *
 * Designed for Atlassian Forge apps (ES module syntax matching src/index.js).
 */

/**
 * Refangs defanged text by replacing common obfuscation patterns.
 * - hxxp:// -> http://, hxxps:// -> https://
 * - [://] / (://) -> ://
 * - [.] / (.) / {[.]} / (dot) -> .
 * - [@] / [at] / (at) / {@} -> @
 * 
 * @param {string} text - Raw input text which may contain defanged indicators.
 * @returns {string} Refanged text.
 */
export function refang(text) {
  if (!text || typeof text !== 'string') {
    return '';
  }

  let cleaned = text;

  // Replace defanged protocols
  cleaned = cleaned.replace(/hxxps?:\/\//gi, (match) => {
    return match.toLowerCase().replace('hxxp', 'http');
  });

  // Replace defanged protocol separators like [://]
  cleaned = cleaned.replace(/\[\:\/\/\]|\(\:\/\)/gi, '://');

  // Replace bracketed/parenthesized dots in domains/IPs/URLs
  cleaned = cleaned.replace(/\[\.\]|\(\.\)|\{\.\}|\(dot\)|\[dot\]/gi, '.');

  // Replace defanged at symbols in emails
  cleaned = cleaned.replace(/\[@\]|\(\@\)|\(at\)|\[at\]|\{at\}|\{\@\}/gi, '@');

  return cleaned;
}

/**
 * Checks if an IPv4 address is private, loopback, link-local, or otherwise internal/reserved.
 * RFC 1918, RFC 1122 (loopback), RFC 3927 (link-local), RFC 6598 (CGNAT).
 * 
 * @param {string} ip - IPv4 address string.
 * @returns {boolean} True if internal/private, false if external.
 */
export function isPrivateIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(p => isNaN(p) || p < 0 || p > 255)) {
    return false;
  }

  const [a, b] = parts;

  // 10.0.0.0/8
  if (a === 10) return true;
  // 172.16.0.0/12 (172.16.0.0 - 172.31.255.255)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.168.0.0/16
  if (a === 192 && b === 168) return true;
  // 127.0.0.0/8 (Loopback)
  if (a === 127) return true;
  // 169.254.0.0/16 (Link-local)
  if (a === 169 && b === 254) return true;
  // 100.64.0.0/10 (Carrier-grade NAT: 100.64.0.0 - 100.127.255.255)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 0.0.0.0/8 (This network)
  if (a === 0) return true;

  return false;
}

/**
 * Checks if an IPv6 address is private, local, or loopback.
 * Requires the string to contain at least one hex digit to avoid false matches like "std::string".
 * 
 * @param {string} ip - IPv6 address string.
 * @returns {boolean} True if internal/local, false if external.
 */
export function isPrivateIpv6(ip) {
  if (!ip || !/[0-9a-fA-F]/.test(ip)) {
    return false;
  }
  const lower = ip.toLowerCase();
  // Loopback ::1
  if (lower === '::1' || lower === '0000:0000:0000:0000:0000:0000:0000:0001') return true;
  // Link-local fe80::/10
  if (lower.startsWith('fe80:') || lower.startsWith('fe81:') || lower.startsWith('fe82:') || lower.startsWith('fe83:')) return true;
  // Unique local fc00::/7 (fc00:: - fdff::)
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
  // Unspecified ::
  if (lower === '::' || lower.replace(/:/g, '') === '00000000000000000000000000000000') return true;

  return false;
}

/**
 * Common file extensions that should NOT be extracted as standalone domains.
 */
const COMMON_FILE_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'txt', 'csv', 'json', 'xml',
  'js', 'ts', 'py', 'sh', 'log', 'png', 'jpg', 'jpeg', 'gif', 'exe', 'dll',
  'zip', 'md', 'html', 'css'
]);

/**
 * Determines if a candidate domain ends with a common file extension.
 * 
 * @param {string} domain - Domain string.
 * @returns {boolean} True if it represents a file name rather than a domain.
 */
export function isFileExtensionDomain(domain) {
  if (!domain) return false;
  const parts = domain.split('.');
  if (parts.length < 2) return false;
  const tld = parts[parts.length - 1].toLowerCase();
  return COMMON_FILE_EXTENSIONS.has(tld);
}

/**
 * Determines if a candidate domain or dotted string is actually a software version string.
 * e.g., 1.2.3, v1.2.3, 1.2.3.4.5, etc.
 * 
 * @param {string} str - Candidate string.
 * @returns {boolean} True if it looks like a version string.
 */
export function isVersionString(str) {
  if (!str) return false;
  // Starts with 'v' followed by numbers and dots (e.g. v1.2.3, v2.0)
  if (/^v\d+(\.\d+)+[a-z0-9-]*$/i.test(str)) return true;
  // 3-part or 5+-part numeric dot-separated strings (IPv4 is strictly 4 parts)
  const parts = str.split('.');
  if (parts.length === 3 && parts.every(p => /^\d+$/.test(p))) return true;
  if (parts.length > 4 && parts.every(p => /^\d+$/.test(p))) return true;
  // Semantic versioning with dash/plus (e.g. 1.0.0-beta, 2.1.4+build)
  if (/^\d+\.\d+\.\d+[\-+]/i.test(str)) return true;

  return false;
}

/**
 * Helper to check if a string is a valid IPv4 address.
 */
function isValidIpv4(str) {
  const parts = str.split('.').map(Number);
  return parts.length === 4 && parts.every(p => !isNaN(p) && p >= 0 && p <= 255);
}

/**
 * Main parser function to extract all indicators of compromise (IOCs) from text.
 * 
 * @param {string} text - Raw input text containing potential IOCs.
 * @returns {Object} { iocs: Array<{value, type, [tag]>}, byType: Object, count: number }
 */
export function parseIOCs(text) {
  if (!text || typeof text !== 'string') {
    return {
      iocs: [],
      byType: {
        ipv4: [],
        ipv6: [],
        domain: [],
        url: [],
        email: [],
        md5: [],
        sha1: [],
        sha256: []
      },
      count: 0
    };
  }

  // Refang the text first
  const cleanText = refang(text);

  // Storage for extracted items (using Map keyed by `${type}:${normalizedValue}` for deduplication)
  const uniqueMap = new Map();

  // Helper to add IOC
  const addIOC = (rawVal, type, extraProps = {}) => {
    if (!rawVal) return;
    let value = rawVal.trim();
    
    // Clean trailing punctuation that often attaches to extracted entities in text
    value = value.replace(/[\),.;!?]+$/, '');
    if (!value) return;

    // Normalization based on type
    if (type === 'domain' || type === 'email' || type === 'url' || type === 'md5' || type === 'sha1' || type === 'sha256') {
      value = value.toLowerCase();
    }

    // Skip if version string for domains/ips
    if ((type === 'domain' || type === 'ipv4') && isVersionString(value)) {
      return;
    }

    // Skip if file extension domain (e.g. report.pdf)
    if (type === 'domain' && isFileExtensionDomain(value)) {
      return;
    }

    const key = `${type}:${value}`;
    if (!uniqueMap.has(key)) {
      const entry = { value, type, ...extraProps };
      uniqueMap.set(key, entry);
    }
  };

  // 1. Extract Hashes first with strict whole-token matching
  const sha256Regex = /\b[a-fA-F0-9]{64}\b/g;
  let match;
  const consumedRanges = [];

  while ((match = sha256Regex.exec(cleanText)) !== null) {
    addIOC(match[0], 'sha256');
    consumedRanges.push([match.index, match.index + match[0].length]);
  }

  const sha1Regex = /\b[a-fA-F0-9]{40}\b/g;
  while ((match = sha1Regex.exec(cleanText)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    const overlapped = consumedRanges.some(([s, e]) => start >= s && end <= e);
    if (!overlapped) {
      addIOC(match[0], 'sha1');
      consumedRanges.push([start, end]);
    }
  }

  const md5Regex = /\b[a-fA-F0-9]{32}\b/g;
  while ((match = md5Regex.exec(cleanText)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    const overlapped = consumedRanges.some(([s, e]) => start >= s && end <= e);
    if (!overlapped) {
      addIOC(match[0], 'md5');
      consumedRanges.push([start, end]);
    }
  }

  const isConsumed = (start, end) => {
    return consumedRanges.some(([s, e]) => !(end <= s || start >= e));
  };

  // 2. Extract URLs
  const urlRegex = /\b(?:https?|ftp):\/\/[^\s"'<>]+/gi;
  while ((match = urlRegex.exec(cleanText)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (!isConsumed(start, end)) {
      let urlVal = match[0].replace(/[\),.;!?]+$/, '');
      addIOC(urlVal, 'url');
      consumedRanges.push([start, end]);

      // Requirement: When a URL is extracted, also extract its hostname as a domain (or ipv4/ipv6 if IP)
      try {
        const parsedUrl = new URL(urlVal);
        const hostname = parsedUrl.hostname;
        if (hostname) {
          if (isValidIpv4(hostname)) {
            const tag = isPrivateIpv4(hostname) ? 'internal' : 'external';
            addIOC(hostname, 'ipv4', { tag });
          } else if (hostname.includes(':') && /[0-9a-fA-F]/.test(hostname)) {
            const cleanHost = hostname.replace(/^\[|\]$/g, ''); // remove brackets if any
            const tag = isPrivateIpv6(cleanHost) ? 'internal' : 'external';
            addIOC(cleanHost, 'ipv6', { tag });
          } else {
            addIOC(hostname, 'domain');
          }
        }
      } catch (e) {
        // Fallback if URL parsing fails
      }
    }
  }

  // 3. Extract Emails
  const emailRegex = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
  while ((match = emailRegex.exec(cleanText)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (!isConsumed(start, end)) {
      addIOC(match[0], 'email');
      consumedRanges.push([start, end]);
    }
  }

  // 4. Extract IPv4 Addresses
  const ipv4Regex = /\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g;
  while ((match = ipv4Regex.exec(cleanText)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (!isConsumed(start, end)) {
      const ip = match[0];
      const tag = isPrivateIpv4(ip) ? 'internal' : 'external';
      addIOC(ip, 'ipv4', { tag });
      consumedRanges.push([start, end]);
    }
  }

  // 5. Extract IPv6 Addresses (requiring hex digits to avoid std::string etc.)
  const ipv6Regex = /\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|\b(?:[0-9a-fA-F]{1,4}:){1,7}:|\b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|\b(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|\b(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|\b(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|\b(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|\b[0-9a-fA-F]{1,4}:(?:(?::[0-9a-fA-F]{1,4}){1,6})|:(?:(?::[0-9a-fA-F]{1,4}){1,7}|:)\b/g;
  while ((match = ipv6Regex.exec(cleanText)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (!isConsumed(start, end)) {
      const ip = match[0];
      // Strictly require at least one hex digit and valid private/external check
      if (/[0-9a-fA-F]/.test(ip)) {
        const tag = isPrivateIpv6(ip) ? 'internal' : 'external';
        addIOC(ip, 'ipv6', { tag });
        consumedRanges.push([start, end]);
      }
    }
  }

  // 6. Extract Domains
  const domainRegex = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b/g;
  while ((match = domainRegex.exec(cleanText)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (!isConsumed(start, end)) {
      const domain = match[0];
      if (!isVersionString(domain) && !isFileExtensionDomain(domain)) {
        addIOC(domain, 'domain');
        consumedRanges.push([start, end]);
      }
    }
  }

  // Compile final results into flat list and grouped byType
  const iocs = Array.from(uniqueMap.values());
  const byType = {
    ipv4: iocs.filter(item => item.type === 'ipv4'),
    ipv6: iocs.filter(item => item.type === 'ipv6'),
    domain: iocs.filter(item => item.type === 'domain'),
    url: iocs.filter(item => item.type === 'url'),
    email: iocs.filter(item => item.type === 'email'),
    md5: iocs.filter(item => item.type === 'md5'),
    sha1: iocs.filter(item => item.type === 'sha1'),
    sha256: iocs.filter(item => item.type === 'sha256')
  };

  return {
    iocs,
    byType,
    count: iocs.length
  };
}
