/**
 * CSS Containment & Channel Exfiltration Auditor (H5a)
 * Enforces layout/paint containment, bounded z-index, and blocks CSS URL/import
 * and attribute-selector exfiltration channels without external dependencies.
 *
 * This is a regex auditor over escape-decoded text, not a CSS parser. It is a lint, not a security boundary:
 * pair it with a Content-Security-Policy that forbids the fetches it looks for.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Resolves CSS escapes (backslash + 1-6 hex digits + one optional whitespace, and backslash + any other
 * character) so that `\68ttps:`, `@\69mport` or `\66ixed` are audited as the browser will read them.
 */
export function decodeCssEscapes(text) {
  return String(text)
    .replace(/\\(?:\r\n|[\n\r\f])/g, "")
    .replace(/\\([0-9a-fA-F]{1,6})[ \t\r\n\f]?/g, (_, hex) => {
      const cp = Number.parseInt(hex, 16);
      return cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) ? "\uFFFD" : String.fromCodePoint(cp);
    })
    .replace(/\\([^0-9a-fA-F\r\n\f])/g, "$1");
}

const FETCHABLE = /^(https?:|\/\/|ftp:|wss?:|data:)/i;

export function auditCssBox(cssText, policy = {}) {
  const maxZIndex = policy.maxZIndex ?? 1000;
  const requireContain = policy.requireContain ?? true;
  const allowFixedPosition = policy.allowFixedPosition ?? false;
  const allowExternalUrl = policy.allowExternalUrl ?? false;
  const allowImport = policy.allowImport ?? false;
  const allowAttributeProbe = policy.allowAttributeProbe ?? false;

  const src = decodeCssEscapes(String(cssText || "").replace(/\/\*[\s\S]*?\*\//g, ""));
  const violations = [];

  if (!allowImport && /@import\b/i.test(src)) {
    violations.push({
      code: "CSS_IMPORT_DENIED",
      message: "@import channel forbidden inside CSS Boundary Box",
    });
  }

  if (!allowExternalUrl) {
    const urlRegex = /url\s*\(\s*(['"]?)([^)'"\s]+)\1\s*\)/gi;
    let m;
    while ((m = urlRegex.exec(src)) !== null) {
      const target = m[2];
      if (FETCHABLE.test(target) || target.startsWith("/")) {
        violations.push({
          code: "CSS_URL_EXFIL_DENIED",
          message: `External/fetchable url(${target}) forbidden inside CSS Boundary Box`,
        });
      }
    }
    // image-set(), -webkit-image-set() and src() also accept a bare string as a fetchable URL.
    const fnRegex = /(?:-webkit-)?image-set\s*\(([^)]*)\)|\bsrc\s*\(([^)]*)\)/gi;
    while ((m = fnRegex.exec(src)) !== null) {
      const inner = m[1] ?? m[2] ?? "";
      const strRegex = /(['"])([^'"]*)\1/g;
      let sm;
      while ((sm = strRegex.exec(inner)) !== null) {
        if (FETCHABLE.test(sm[2].trim()) || sm[2].trim().startsWith("/")) {
          violations.push({
            code: "CSS_URL_EXFIL_DENIED",
            message: `External/fetchable string URL ${sm[2]} inside ${m[0].split("(")[0]}() forbidden`,
          });
        }
      }
    }
  }

  if (!allowAttributeProbe) {
    // Quoted or unquoted value, optional case flag (input[value^=a i]).
    const attrProbeRegex = /\[\s*[a-zA-Z0-9_-]+\s*[*^$~|]?=\s*(?:'[^']*'|"[^"]*"|[^\]\s'"]+)\s*[is]?\s*\]/g;
    let m;
    while ((m = attrProbeRegex.exec(src)) !== null) {
      if (/\^=|\*=|\$=/.test(m[0])) {
        violations.push({
          code: "CSS_ATTR_PROBE_DENIED",
          message: `Attribute prefix/substring exfiltration selector ${m[0]} forbidden`,
        });
      }
    }
  }

  const zRegex = /z-index\s*:\s*(-?\d+)/gi;
  let zm;
  while ((zm = zRegex.exec(src)) !== null) {
    const z = Number.parseInt(zm[1], 10);
    if (z > maxZIndex || z < -maxZIndex) {
      violations.push({
        code: "CSS_ZINDEX_ESCAPE",
        message: `z-index: ${z} escapes Boundary Box range [-${maxZIndex}, ${maxZIndex}]`,
      });
    }
  }

  if (!allowFixedPosition && /position\s*:\s*fixed\b/i.test(src)) {
    violations.push({
      code: "CSS_FIXED_POS_DENIED",
      message: "position: fixed escapes local layout Boundary Box",
    });
  }

  const hasContain = /contain\s*:\s*[^;]*(layout|strict|content)/i.test(src);
  if (requireContain && !hasContain) {
    violations.push({
      code: "CSS_MISSING_CONTAINMENT",
      message: "Missing explicit geometric containment (`contain: layout style paint` or `content`/`strict`)",
    });
  }

  return {
    ok: violations.length === 0,
    hasContain,
    violations,
  };
}
