/**
 * Unit Tests for Deterministic IOC Parser
 * Uses Node's built-in test runner (node:test and node:assert).
 */

import test from 'node:test';
import assert from 'node:assert';
import { refang, isPrivateIpv4, isPrivateIpv6, isVersionString, parseIOCs } from './parser.js';

test('refang utility function', () => {
  assert.strictEqual(refang('hxxp://example[.]com/path'), 'http://example.com/path');
  assert.strictEqual(refang('hxxps://evil(.)example[.]com/malware?id=123'), 'https://evil.example.com/malware?id=123');
  assert.strictEqual(refang('user[@]example[.]com'), 'user@example.com');
  assert.strictEqual(refang('user[at]example(dot)com'), 'user@example.com');
  assert.strictEqual(refang('bob{@}example(.)com'), 'bob@example.com');
  assert.strictEqual(refang(''), '');
  assert.strictEqual(refang(null), '');
});

test('IP internal vs external classification', () => {
  // IPv4 internal (RFC 1918, loopback, link-local, cgnat)
  assert.strictEqual(isPrivateIpv4('10.0.0.1'), true);
  assert.strictEqual(isPrivateIpv4('172.16.5.5'), true);
  assert.strictEqual(isPrivateIpv4('192.168.1.100'), true);
  assert.strictEqual(isPrivateIpv4('127.0.0.1'), true);
  assert.strictEqual(isPrivateIpv4('169.254.1.1'), true);
  assert.strictEqual(isPrivateIpv4('100.64.1.1'), true);
  // IPv4 external
  assert.strictEqual(isPrivateIpv4('8.8.8.8'), false);
  assert.strictEqual(isPrivateIpv4('1.1.1.1'), false);
  assert.strictEqual(isPrivateIpv4('203.0.113.5'), false);

  // IPv6 internal/local
  assert.strictEqual(isPrivateIpv6('::1'), true);
  assert.strictEqual(isPrivateIpv6('fe80::1ff:fe23:4567:890a'), true);
  assert.strictEqual(isPrivateIpv6('fc00::1'), true);
  // IPv6 external
  assert.strictEqual(isPrivateIpv6('2001:db8::1'), false);
});

test('Version string detection', () => {
  assert.strictEqual(isVersionString('1.2.3'), true);
  assert.strictEqual(isVersionString('v1.2.3'), true);
  assert.strictEqual(isVersionString('1.2.3.4.5'), true);
  assert.strictEqual(isVersionString('1.0.0-beta'), true);
  assert.strictEqual(isVersionString('1.2.3.4'), false); // 4-part IPv4
  assert.strictEqual(isVersionString('example.com'), false);
});

test('parseIOCs with empty and garbage inputs', () => {
  const emptyRes = parseIOCs('');
  assert.strictEqual(emptyRes.count, 0);
  assert.deepStrictEqual(emptyRes.iocs, []);

  const nullRes = parseIOCs(null);
  assert.strictEqual(nullRes.count, 0);

  const garbageRes = parseIOCs('This is just random text with no indicators whatsoever! 12345 abcdef.');
  assert.strictEqual(garbageRes.count, 0);
});

test('parseIOCs extracts and structures all IOC types correctly', () => {
  const sampleText = `
    Hello team, we detected malicious activity from hxxps://evil[.]example[.]com/payload?id=abc.
    The C2 server IP is 192.168.1.50 (internal) and external router 8.25.42.12.
    Also contacted 2001:db8::68 and local loopback ::1.
    Contact admin at support[@]safe[.]org or admin[at]evil[.]example[.]com.
    File hashes:
    MD5: d41d8cd98f00b204e9800998ecf8427e
    SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709
    SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    Version string v1.2.3 and 1.2.3 should be ignored.
  `;

  const result = parseIOCs(sampleText);

  assert.ok(result.count > 0);
  assert.ok(Array.isArray(result.iocs));
  assert.ok(result.byType);

  // Validate object shape for every IOC: { value, type, [tag] }
  for (const ioc of result.iocs) {
    assert.ok(ioc.value, 'IOC must have value');
    assert.ok(ioc.type, 'IOC must have type');
    assert.ok(['ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256'].includes(ioc.type));
    if (ioc.type === 'ipv4' || ioc.type === 'ipv6') {
      assert.ok(ioc.tag === 'internal' || ioc.tag === 'external', 'IP must have tag internal or external');
    }
    if (['md5', 'sha1', 'sha256'].includes(ioc.type)) {
      assert.strictEqual(typeof ioc.value, 'string');
    }
  }

  // Check specific findings
  const urlIOC = result.iocs.find(i => i.type === 'url');
  assert.strictEqual(urlIOC.value, 'https://evil.example.com/payload?id=abc');

  const internalIp = result.iocs.find(i => i.value === '192.168.1.50');
  assert.strictEqual(internalIp.tag, 'internal');

  const externalIp = result.iocs.find(i => i.value === '8.25.42.12');
  assert.strictEqual(externalIp.tag, 'external');

  const sha256IOC = result.iocs.find(i => i.type === 'sha256');
  assert.strictEqual(sha256IOC.value, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');

  // Verify that a SHA256 string did NOT produce an MD5 or SHA1 from part of it (whole-token matching)
  const md5List = result.byType.md5.map(i => i.value);
  const sha1List = result.byType.sha1.map(i => i.value);
  assert.strictEqual(md5List.includes('e3b0c44298fc1c149afbf4c8996fb924'), false);
  assert.strictEqual(sha1List.includes('e3b0c44298fc1c149afbf4c8996fb92427ae41e46'), false);
});

test('Deduplication and lowercasing', () => {
  const text = 'EXAMPLE.COM example.com hxxp://EXAMPLE[.]COM/test example[.]com';
  const result = parseIOCs(text);

  // Should deduplicate domains/URLs
  const domains = result.byType.domain.map(i => i.value);
  assert.deepStrictEqual(domains, ['example.com']);
  assert.strictEqual(result.byType.domain[0].value, 'example.com'); // lowercased
});

// Additional explicit tests requested
test('Test A: Complex beacon text parsing and constraints', () => {
  const input = 'Beacon to hxxp://evil[.]example/path from 203.0.113.7 and 10.0.0.5, contact bob{@}example(.)com, hash d41d8cd98f00b204e9800998ecf8427e, build 1.2.3, file report.pdf, repeat 203.0.113.7, see std::string';
  const result = parseIOCs(input);

  // 203.0.113.7 exactly once and external
  const ip203 = result.iocs.filter(i => i.value === '203.0.113.7');
  assert.strictEqual(ip203.length, 1);
  assert.strictEqual(ip203[0].type, 'ipv4');
  assert.strictEqual(ip203[0].tag, 'external');

  // 10.0.0.5 internal
  const ip10 = result.iocs.find(i => i.value === '10.0.0.5');
  assert.ok(ip10);
  assert.strictEqual(ip10.type, 'ipv4');
  assert.strictEqual(ip10.tag, 'internal');

  // url http://evil.example/path
  const url = result.iocs.find(i => i.type === 'url');
  assert.ok(url);
  assert.strictEqual(url.value, 'http://evil.example/path');

  // domain evil.example (from url or text)
  const domain = result.iocs.find(i => i.type === 'domain' && i.value === 'evil.example');
  assert.ok(domain);

  // email bob@example.com
  const email = result.iocs.find(i => i.type === 'email');
  assert.ok(email);
  assert.strictEqual(email.value, 'bob@example.com');

  // exactly one md5
  assert.strictEqual(result.byType.md5.length, 1);
  assert.strictEqual(result.byType.md5[0].value, 'd41d8cd98f00b204e9800998ecf8427e');

  // no 1.2.3 (version)
  const versionIOC = result.iocs.find(i => i.value === '1.2.3');
  assert.strictEqual(versionIOC, undefined);

  // no report.pdf (file extension)
  const fileIOC = result.iocs.find(i => i.value === 'report.pdf' || i.value === 'pdf');
  assert.strictEqual(fileIOC, undefined);

  // no ipv6 (std::string should not trigger ipv6)
  assert.strictEqual(result.byType.ipv6.length, 0);
});

test('Test B: Domain extraction for host10.example and srv2.test', () => {
  const result = parseIOCs('host10.example and srv2.test');
  const domains = result.byType.domain.map(i => i.value);
  assert.ok(domains.includes('host10.example'));
  assert.ok(domains.includes('srv2.test'));
});

test('Test C: Lone 64-char sha256 yields exactly 1 indicator', () => {
  const sha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const result = parseIOCs(sha);
  assert.strictEqual(result.count, 1);
  assert.strictEqual(result.iocs[0].type, 'sha256');
  assert.strictEqual(result.iocs[0].value, sha);
});

test('Test D: refang bob{@}example(.)com', () => {
  assert.strictEqual(refang('bob{@}example(.)com'), 'bob@example.com');
});
