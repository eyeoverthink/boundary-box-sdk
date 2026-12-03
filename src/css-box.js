/**
 * CSS Containment & Channel Exfiltration Auditor (H5a)
 * Enforces layout/paint containment, bounded z-index, and blocks CSS URL/import
 * and attribute-selector exfiltration channels without external dependencies.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

export function auditCssBox(cssText, policy = {}) {
  const maxZIndex = policy.maxZIndex ?? 1000;
  const requireContain = policy.requireContain ?? true;
  const allowFixedPosition = policy.allowFixedPosition ?? false;
  const allowExternalUrl = policy.allowExternalUrl ?? false;
  const allowImport = policy.allowImport ?? false;
  const allowAttributeProbe = policy.allowAttributeProbe ?? false;

  const src = String(cssText || "").replace(/\/\*[\s\S]*?\*\//g, "");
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
      if (/^(https?:|\/\/|ftp:|ws:|data:)/i.test(target) || target.startsWith("/")) {
        violations.push({
          code: "CSS_URL_EXFIL_DENIED",
          message: `External/fetchable url(${target}) forbidden inside CSS Boundary Box`,
        });
      }
    }
  }

  if (!allowAttributeProbe) {
    const attrProbeRegex = /\[\s*[a-zA-Z0-9_-]+\s*[*^$~|]?=\s*['"][^'"]*['"]\s*\]/g;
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
