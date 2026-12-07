import { normalizeSameSite } from './cookie_helpers.js';

export function cookieMatchesSearch(cookie, pattern) {
  const normalizedPattern = String(pattern ?? '')
    .trim()
    .toLowerCase();
  if (normalizedPattern === '') return true;

  return [cookie?.name, cookie?.domain, cookie?.value].some((field) =>
    String(field ?? '')
      .toLowerCase()
      .includes(normalizedPattern),
  );
}

export function buildBlockRule({ domainChecked, domain, nameChecked, name, valueChecked, value }) {
  const rule = {};

  addRuleCriterion(rule, 'domain', domainChecked, domain);
  addRuleCriterion(rule, 'name', nameChecked, name);
  addRuleCriterion(rule, 'value', valueChecked, value);

  return isValidBlockRule(rule) ? rule : null;
}

export function isValidBlockRule(rule) {
  if (rule === null || typeof rule !== 'object') return false;

  return ['domain', 'name', 'value'].some((key) => typeof rule[key] === 'string' && rule[key].trim() !== '');
}

export async function readCookieImportFile(file) {
  if (file === null || typeof file?.text !== 'function') {
    throw new TypeError('A readable import file is required.');
  }

  return file.text();
}

export function parseCookieImport(text, defaultUrl) {
  const source = String(text ?? '').replace(/^\uFEFF/, '');
  if (source.trim() === '') throw new Error('The cookie import is empty.');

  const trimmedStart = source.trimStart();
  if (/^[\[{]/.test(trimmedStart)) return createImportResult('json', parseJsonCookies(trimmedStart, defaultUrl));

  const lines = source.split(/\r?\n/);
  if (lines.some((line) => /^\s*Set-Cookie3:/i.test(line))) {
    return createImportResult('lpw', parseLwpCookies(lines, defaultUrl));
  }
  if (lines.some(isNetscapeCookieLine) || lines.some((line) => /^\s*#\s*Netscape HTTP Cookie File/i.test(line))) {
    return createImportResult('netscape', parseNetscapeCookies(lines, defaultUrl));
  }
  if (lines.some((line) => !/^\s*\/\//.test(line) && line.includes('='))) {
    return createImportResult('semicolonPairs', parseSemicolonPairs(lines, defaultUrl));
  }

  throw new Error('Unsupported cookie import format.');
}

function parseJsonCookies(source, defaultUrl) {
  const parsed = JSON.parse(source);
  const cookies = Array.isArray(parsed) ? parsed : [parsed];
  const defaultScope = getOptionalDefaultCookieScope(defaultUrl) ?? findJsonFallbackScope(cookies);
  return cookies.map((cookie, index) => {
    assertCookieRecord(cookie, index);
    return normalizeJsonCookie(cookie, index, defaultScope);
  });
}

function findJsonFallbackScope(cookies) {
  for (const cookie of cookies) {
    if (cookie === null || typeof cookie !== 'object' || Array.isArray(cookie)) continue;

    const urlValue = firstDefined(cookie.url, cookie.URL);
    if (urlValue !== undefined && urlValue !== null) {
      const parsedUrl = parseCookieUrl(urlValue);
      if (parsedUrl !== null) return parsedUrl;
    }

    const domain = normalizeDomain(firstDefined(cookie.domain, cookie.host, cookie.hostname, cookie.host_name));
    if (domain !== undefined) return { domain, path: '/', secure: parseBoolean(cookie.secure, false) };
  }
  return null;
}

function normalizeJsonCookie(cookie, index, defaultScope) {
  const normalized = { ...cookie };
  const urlValue = firstDefined(cookie.url, cookie.URL);
  let domain = normalizeDomain(firstDefined(cookie.domain, cookie.host, cookie.hostname, cookie.host_name));
  let path = firstDefined(cookie.path, cookie.Path);
  let secure = firstDefined(cookie.secure, cookie.Secure);

  if (urlValue !== undefined && urlValue !== null && String(urlValue).trim() !== '') {
    const parsedUrl = parseCookieUrl(urlValue);
    if (parsedUrl !== null) {
      if (domain === undefined) domain = parsedUrl.domain;
      if (path === undefined) path = parsedUrl.path;
      if (secure === undefined) secure = parsedUrl.secure;
    }
  }

  if (domain === undefined && defaultScope !== null) {
    domain = defaultScope.domain;
    if (path === undefined) path = defaultScope.path;
    if (secure === undefined) secure = defaultScope.secure;
  }
  if (domain === undefined) {
    throw new Error(`Cookie ${index + 1} does not include a usable host, domain, or URL.`);
  }

  const hostOnly = parseBoolean(firstDefined(cookie.hostOnly, cookie.host_only), domain.startsWith('.') === false);
  if (hostOnly) domain = domain.replace(/^\./, '');

  const expirationDate = parseExpirationDate(
    firstDefined(cookie.expirationDate, cookie.expiration_date, cookie.expire_at, cookie.expiration, cookie.expires),
  );
  const httpOnly = parseBoolean(firstDefined(cookie.httpOnly, cookie.http_only), false);
  const session = parseBoolean(cookie.session, expirationDate === undefined);
  const sameSite = normalizeSameSite(firstDefined(cookie.sameSite, cookie.same_site));

  delete normalized.URL;
  delete normalized.host;
  delete normalized.hostname;
  delete normalized.host_name;
  delete normalized.host_only;
  delete normalized.http_only;
  delete normalized.expiration_date;
  delete normalized.expire_at;
  delete normalized.expiration;
  delete normalized.expires;
  delete normalized.sameSite;
  delete normalized.same_site;

  return {
    ...normalized,
    domain,
    hostOnly,
    path: path === undefined || path === null || path === '' ? '/' : String(path),
    secure: parseBoolean(secure, false),
    httpOnly,
    session,
    ...(session || expirationDate === undefined ? {} : { expirationDate }),
    ...(sameSite === undefined ? {} : { sameSite }),
  };
}

function parseNetscapeCookies(lines, defaultUrl) {
  const defaultScope = getOptionalDefaultCookieScope(defaultUrl);
  return lines.filter(isNetscapeCookieLine).map((line, index) => {
    let httpOnly = false;
    let cookieLine = line.trimStart();
    if (/^#HttpOnly_/i.test(cookieLine)) {
      httpOnly = true;
      cookieLine = cookieLine.replace(/^#HttpOnly_/i, '');
    }

    const fields = cookieLine.split('\t');
    if (fields.length < 6) throw new Error(`Invalid Netscape cookie on line ${index + 1}.`);
    if (fields.length === 6) fields.unshift('');
    const [domainField, includeSubdomains, path, secure, expires, name, ...valueParts] = fields;
    const expirationDate = Number(expires);
    const domain = normalizeDomain(domainField) ?? defaultScope?.domain;
    if (domain === undefined) throw new Error(`Netscape cookie ${index + 1} does not include a domain.`);

    return {
      domain,
      hostOnly: includeSubdomains.trim().toUpperCase() !== 'TRUE',
      path: path || '/',
      secure: secure.trim().toUpperCase() === 'TRUE',
      httpOnly,
      session: !Number.isFinite(expirationDate) || expirationDate <= 0,
      ...(Number.isFinite(expirationDate) && expirationDate > 0 ? { expirationDate } : {}),
      name,
      value: valueParts.join('\t'),
    };
  });
}

function firstDefined(...values) {
  return values.find((value) => value !== undefined && value !== null);
}

function parseBoolean(value, fallback) {
  if (value === undefined || value === null) return fallback;
  if (typeof value === 'boolean') return value;
  const text = String(value).trim().toLowerCase();
  if (['true', '1', 'yes', 'y'].includes(text)) return true;
  if (['false', '0', 'no', 'n'].includes(text)) return false;
  return fallback;
}

function normalizeDomain(value) {
  if (value === undefined || value === null) return undefined;
  let domain = String(value).trim();
  if (domain === '') return undefined;

  if (/^[a-z][a-z\d+.-]*:\/\//i.test(domain)) {
    const parsedUrl = parseCookieUrl(domain);
    return parsedUrl?.domain;
  }

  const hasLeadingDot = domain.startsWith('.');
  domain = domain.replace(/^\.+/, '').split('/')[0].replace(/:\d+$/, '');
  if (domain === '') return undefined;
  return `${hasLeadingDot ? '.' : ''}${domain.toLowerCase()}`;
}

function parseCookieUrl(value) {
  try {
    const url = new URL(String(value).trim());
    if (!['http:', 'https:'].includes(url.protocol) || url.hostname === '') return null;
    return {
      domain: url.hostname,
      path: url.pathname || '/',
      secure: url.protocol === 'https:',
    };
  } catch {
    return null;
  }
}

function parseSemicolonPairs(lines, defaultUrl) {
  const scope = getDefaultCookieScope(defaultUrl);
  const body = lines
    .filter((line) => !/^\s*\/\//.test(line))
    .join(';')
    .trim();

  return body
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((pair, index) => {
      const separator = pair.indexOf('=');
      if (separator < 0) throw new Error(`Invalid name=value cookie at position ${index + 1}.`);
      return {
        ...scope,
        name: pair.slice(0, separator).trim(),
        value: pair.slice(separator + 1).trim(),
      };
    });
}

function parseLwpCookies(lines, defaultUrl) {
  const defaultScope = getOptionalDefaultCookieScope(defaultUrl);
  return lines
    .map((line) => line.trim())
    .filter((line) => /^Set-Cookie3:/i.test(line))
    .map((line, index) => {
      const payload = line.replace(/^Set-Cookie3:\s*/i, '');
      const cookieMatch = /^([^=;\s]+)=([\s\S]*?)(?=;\s*(?:path|domain|path_spec|expires|version|secure|httponly|samesite)(?:\s*=|\s*;|\s*$)|$)/i.exec(payload);
      if (cookieMatch === null) throw new Error(`Invalid Perl::LWP cookie on line ${index + 1}.`);

      const attributes = parseCookieAttributes(payload.slice(cookieMatch[0].length));
      const domain = attributes.domain || defaultScope?.domain;
      if (!domain) throw new Error(`Perl::LWP cookie ${index + 1} does not include a domain.`);
      const expirationDate = parseExpirationDate(attributes.expires);
      const sameSite = normalizeSameSite(attributes.samesite);

      return {
        domain,
        hostOnly: attributes.domain === undefined,
        path: attributes.path || '/',
        secure: attributes.secure !== undefined,
        httpOnly: attributes.httponly !== undefined,
        session: expirationDate === undefined,
        ...(expirationDate === undefined ? {} : { expirationDate }),
        ...(sameSite === undefined ? {} : { sameSite }),
        name: cookieMatch[1],
        value: cookieMatch[2],
      };
    });
}

function parseCookieAttributes(text) {
  const attributes = {};
  const attributePattern = /(?:^|;)\s*([A-Za-z_][\w-]*)(?:\s*=\s*(?:"([^"]*)"|([^;]*)))?/g;
  let match;
  while ((match = attributePattern.exec(text)) !== null) {
    attributes[match[1].toLowerCase()] = (match[2] ?? match[3] ?? '').trim();
  }
  return attributes;
}

function parseExpirationDate(value) {
  if (value === undefined || value === '' || value === '0') return undefined;
  const numericValue = Number(value);
  if (Number.isFinite(numericValue) && numericValue > 0) return numericValue;
  const timestamp = Date.parse(value);
  if (!Number.isNaN(timestamp)) return timestamp / 1000;
  throw new Error(`Invalid cookie expiration date: ${value}`);
}

function getDefaultCookieScope(defaultUrl) {
  const scope = getOptionalDefaultCookieScope(defaultUrl);
  if (scope === null) throw new Error('A valid website URL is required for this import format.');
  return scope;
}

function getOptionalDefaultCookieScope(defaultUrl) {
  let value = String(defaultUrl ?? '').trim();
  if (value === '') return null;
  if (!/^[a-z][a-z\d+.-]*:\/\//i.test(value)) value = `http://${value}`;

  try {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.hostname === '') return null;
    return {
      domain: url.hostname,
      hostOnly: true,
      path: '/',
      secure: url.protocol === 'https:',
      httpOnly: false,
      session: true,
    };
  } catch {
    return null;
  }
}

function createImportResult(format, cookies) {
  if (cookies.length === 0) throw new Error('No cookies were found in the import.');
  return { format, cookies };
}

function assertCookieRecord(cookie, index) {
  if (cookie === null || typeof cookie !== 'object' || Array.isArray(cookie)) {
    throw new Error(`Cookie ${index + 1} is not an object.`);
  }
}

function isNetscapeCookieLine(line) {
  const candidate = line.trimStart().replace(/^#HttpOnly_/i, '');
  return candidate !== '' && !candidate.startsWith('#') && candidate.split('\t').length >= 6;
}
function addRuleCriterion(rule, key, isChecked, value) {
  if (!isChecked || typeof value !== 'string' || value.trim() === '') return;
  rule[key] = value;
}
