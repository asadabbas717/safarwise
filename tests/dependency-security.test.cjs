const test = require("node:test");
const assert = require("node:assert/strict");
const { generateKeyPairSync } = require("node:crypto");
const { assessAudit } = require("../scripts/audit-security.cjs");
const manifest = require("../security/dependency-patches.json");

test("RSA verifies valid digests and rejects extra nested algorithm elements", () => {
  assert.equal(require("node-forge/package.json").version, "1.4.4");
  const forge = require("node-forge");
  const { privateKey: pem } = generateKeyPairSync("rsa", {
    modulusLength: 1024,
    publicExponent: 3,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "pkcs1", format: "pem" },
  });
  const privateKey = forge.pki.privateKeyFromPem(pem);
  const publicKey = forge.pki.setRsaPublicKey(privateKey.n, privateKey.e);
  const digest = forge.md.sha256
    .create()
    .update("SafarWise regression")
    .digest()
    .getBytes();
  const { asn1 } = forge;
  const node = (type, value, constructed = false) =>
    asn1.create(asn1.Class.UNIVERSAL, type, constructed, value);
  const oid = () =>
    node(asn1.Type.OID, asn1.oidToDer(forge.oids.sha256).getBytes());
  const nil = () => node(asn1.Type.NULL, "");
  const extra = () => node(asn1.Type.OCTETSTRING, "garbage");
  for (const children of [[oid()], [oid(), nil()]]) {
    const der = asn1
      .toDer(
        node(
          asn1.Type.SEQUENCE,
          [
            node(asn1.Type.SEQUENCE, children, true),
            node(asn1.Type.OCTETSTRING, digest),
          ],
          true,
        ),
      )
      .getBytes();
    assert.equal(publicKey.verify(digest, privateKey.sign(der, "NONE")), true);
  }
  for (const children of [
    [oid(), nil(), extra()],
    [oid(), extra()],
    [oid(), nil(), nil()],
    [oid(), node(asn1.Type.NULL, "garbage")],
  ]) {
    const der = asn1
      .toDer(
        node(
          asn1.Type.SEQUENCE,
          [
            node(asn1.Type.SEQUENCE, children, true),
            node(asn1.Type.OCTETSTRING, digest),
          ],
          true,
        ),
      )
      .getBytes();
    assert.throws(
      () => publicKey.verify(digest, privateKey.sign(der, "NONE")),
      /DigestInfo/,
    );
  }
});

test("formatting preserves ordinary output", () => {
  const { sprintf, vsprintf } = require("sprintf-js");
  assert.equal(sprintf("%s %.2f", "Rs.", 12.345), "Rs. 12.35");
  assert.equal(vsprintf("%04d", [12]), "0012");
});

test("Xcode 4 generates expected 24-character project IDs", () => {
  const xcode = require("xcode");
  assert.equal(require("xcode/package.json").version, "4.0.0");
  const project = xcode.project("test.pbxproj");
  project.hash = { project: { objects: {} } };
  assert.match(project.generateUuid(), /^[A-F0-9]{24}$/);
});

test("Expo fingerprint uses the fixed minimatch release with compatible matching", () => {
  const { createRequire } = require("node:module");
  const fingerprintRequire = createRequire(
    require.resolve("@expo/fingerprint"),
  );
  const minimatchPackage = fingerprintRequire("minimatch/package.json");
  const { Minimatch } = fingerprintRequire("minimatch");
  assert.equal(minimatchPackage.version, "11.0.9");
  assert.equal(
    new Minimatch("**/node_modules/**", { dot: true }).match(
      "node_modules/pkg",
    ),
    true,
  );
  assert.equal(
    new Minimatch("**/node_modules/**", { dot: true }).match("src/App.js"),
    false,
  );
});

test("security gate blocks unknown advisories and expired backport reviews", () => {
  assert.deepEqual(manifest.advisories, {});
  assert.deepEqual(manifest.patches, []);
  const report = { metadata: {}, vulnerabilities: {} };
  const id = "GHSA-test-test-test";
  manifest.advisories[id] = { name: "braces" };
  manifest.reviewBy = "2026-11-01";
  report.vulnerabilities.braces = {
    via: [
      {
        name: "braces",
        title: "known",
        url: `https://github.com/advisories/${id}`,
      },
    ],
  };
  assert.equal(
    assessAudit(report, { now: new Date("2026-10-15") }).findings.length,
    0,
  );
  assert.equal(
    assessAudit(report, { now: new Date("2026-11-16") }).findings.length,
    1,
  );
  report.vulnerabilities.braces.via[0].url =
    "https://github.com/advisories/GHSA-new-new-new";
  assert.equal(assessAudit(report).findings.length, 1);
  delete manifest.advisories[id];
  manifest.reviewBy = null;
  assert.throws(
    () => assessAudit({ error: "network failure" }),
    /complete report/,
  );
});
