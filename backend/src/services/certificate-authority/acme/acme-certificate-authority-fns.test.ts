import { Knex } from "knex";
import { describe, expect, test, vi } from "vitest";

import type { TActorContext } from "@app/domains/lib/actor-context";

import { CaStatus, CaType } from "../certificate-authority-enums";
import { AcmeDnsProvider } from "./acme-certificate-authority-enums";
import { AcmeProblemError, parseRetryAfterMs } from "./acme-certificate-authority-errors";
import {
  AcmeCertificateAuthorityFns,
  castDbEntryToAcmeCertificateAuthority,
  getZoneRelativeAcmeChallengeName,
  toAcmeErrorLogFields
} from "./acme-certificate-authority-fns";

describe("getZoneRelativeAcmeChallengeName", () => {
  test.each([
    { identifier: "example.com", zone: "example.com", expected: "_acme-challenge" },
    { identifier: "www.example.com", zone: "example.com", expected: "_acme-challenge.www" },
    { identifier: "a.b.example.com", zone: "example.com", expected: "_acme-challenge.a.b" },
    { identifier: "*.example.com", zone: "example.com", expected: "_acme-challenge" },
    { identifier: "*.www.example.com", zone: "example.com", expected: "_acme-challenge.www" },
    { identifier: "WWW.Example.COM.", zone: "example.com", expected: "_acme-challenge.www" },
    { identifier: "www.example.com", zone: "Example.com.", expected: "_acme-challenge.www" }
  ])("names $identifier in zone $zone $expected", ({ identifier, zone, expected }) => {
    expect(getZoneRelativeAcmeChallengeName(identifier, zone)).toBe(expected);
  });

  test.each([
    { identifier: "example.com", zone: "_acme-challenge.example.com" },
    { identifier: "www.other.com", zone: "example.com" },
    { identifier: "acorp.com", zone: "corp.com" },
    { identifier: "www.acorp.com", zone: "corp.com" }
  ])("refuses $identifier outside zone $zone", ({ identifier, zone }) => {
    expect(() => getZoneRelativeAcmeChallengeName(identifier, zone)).toThrow(
      `'${identifier}' is not inside zone '${zone}', so its challenge record can't be created there. Order '${identifier}' from a certificate authority whose DNS zone contains it.`
    );
  });
});

describe("getZoneRelativeAcmeChallengeName with CNAME delegation", () => {
  test.each([
    { target: "_acme-challenge.validation.example.net", expected: "_acme-challenge" },
    { target: "www.validation.example.net.", expected: "www" },
    { target: "_acme-challenge.www.example.com", expected: "_acme-challenge.www" }
  ])("writes a challenge delegated to $target in that zone as $expected", ({ target, expected }) => {
    const zone = target.includes("validation") ? "validation.example.net" : "example.com";
    expect(getZoneRelativeAcmeChallengeName("www.example.com", zone, target)).toBe(expected);
  });

  test.each([
    { target: "lb.vendor.net", identifier: "www.example.com", expected: "_acme-challenge.www" },
    { target: "lb.vendor.net", identifier: "*.example.com", expected: "_acme-challenge" },
    { target: "example.com", identifier: "www.example.com", expected: "_acme-challenge.www" }
  ])(
    "writes $identifier at its own challenge name when the CNAME points to $target",
    ({ target, identifier, expected }) => {
      expect(getZoneRelativeAcmeChallengeName(identifier, "example.com", target)).toBe(expected);
    }
  );

  test.each(["lb.vendor.net", "example.com"])(
    "names the CNAME target when an identifier outside the zone points to %s",
    (target) => {
      expect(() => getZoneRelativeAcmeChallengeName("www.other.com", "example.com", target)).toThrow(
        `'_acme-challenge.www.other.com' points to '${target}', which is not below zone 'example.com', so its challenge record can't be created there. Point the CNAME at a name below 'example.com', or order 'www.other.com' from a certificate authority whose DNS zone contains '${target}'.`
      );
    }
  );
});

describe("toAcmeErrorLogFields", () => {
  const directoryUrl = "https://acme.example.com/acct/s3cr3t-token/directory?key=abc123";

  test("keeps the directory URL's path and query out of the logged fields", () => {
    const fields = toAcmeErrorLogFields(
      new Error(`Attempting to read ACME directory returned error 404: ${directoryUrl}`),
      directoryUrl
    );

    expect(fields.errorName).toBe("Error");
    expect(fields.errorMessage).toContain("returned error 404");
    expect(fields.errorMessage).toContain("https://acme.example.com");
    expect(JSON.stringify(fields)).not.toContain("s3cr3t-token");
    expect(JSON.stringify(fields)).not.toContain("abc123");
  });

  test("keeps an ACME problem's HTTP status and type", () => {
    const fields = toAcmeErrorLogFields(
      new AcmeProblemError(403, "urn:ietf:params:acme:error:unauthorized", "Certificate not found"),
      directoryUrl
    );

    expect(fields).toMatchObject({
      errorMessage: "Certificate not found",
      status: 403,
      problemType: "urn:ietf:params:acme:error:unauthorized"
    });
  });

  test("keeps a transport error's code", () => {
    const err = Object.assign(new Error("socket hang up"), { code: "ECONNRESET" });

    expect(toAcmeErrorLogFields(err, directoryUrl)).toMatchObject({ code: "ECONNRESET" });
  });

  test("logs a thrown non-error value as text", () => {
    expect(toAcmeErrorLogFields("boom", directoryUrl)).toMatchObject({ errorName: "string", errorMessage: "boom" });
  });
});

describe("parseRetryAfterMs", () => {
  test.each([
    { header: "30", expected: 30_000 },
    { header: " 0 ", expected: 0 },
    { header: undefined, expected: undefined },
    { header: "", expected: undefined },
    { header: "-5", expected: undefined },
    { header: "soon", expected: undefined }
  ])("reads Retry-After $header as $expected ms", ({ header, expected }) => {
    expect(parseRetryAfterMs(header)).toBe(expected);
  });

  test("reads an HTTP date as the time left until it", () => {
    const at = new Date(Date.now() + 120_000).toUTCString();
    expect(parseRetryAfterMs(at)).toBeGreaterThan(110_000);
    expect(parseRetryAfterMs(at)).toBeLessThanOrEqual(120_000);
  });
});

describe("castDbEntryToAcmeCertificateAuthority", () => {
  const baseCa = {
    id: "ca-1",
    name: "acme-relay",
    projectId: "project-1",
    status: CaStatus.ACTIVE,
    enableDirectIssuance: false,
    hasDeleteProtection: false
  };

  test("defaults enableUpstreamRevocation to true for legacy rows and keeps DNS config", () => {
    const result = castDbEntryToAcmeCertificateAuthority({
      ...baseCa,
      externalCa: {
        id: "ext-1",
        caId: "ca-1",
        type: CaType.ACME,
        dnsAppConnectionId: "conn-1",
        credentials: null,
        configuration: {
          dnsProvider: AcmeDnsProvider.Cloudflare,
          hostedZoneId: "zone-1",
          directoryUrl: "https://acme.example.com/directory",
          accountEmail: "pki@example.com"
        }
      }
    } as never);

    expect(result.configuration).toEqual({
      dnsAppConnectionId: "conn-1",
      dnsProviderConfig: {
        provider: AcmeDnsProvider.Cloudflare,
        hostedZoneId: "zone-1"
      },
      directoryUrl: "https://acme.example.com/directory",
      accountEmail: "pki@example.com",
      eabKid: undefined,
      eabHmacKey: undefined,
      dnsResolver: undefined,
      enableUpstreamRevocation: true
    });
  });

  test("handles ACME CA without DNS app connection and preserves enableUpstreamRevocation=false", () => {
    const result = castDbEntryToAcmeCertificateAuthority({
      ...baseCa,
      externalCa: {
        id: "ext-1",
        caId: "ca-1",
        type: CaType.ACME,
        dnsAppConnectionId: null,
        credentials: null,
        configuration: {
          directoryUrl: "https://relay.example.com/directory",
          accountEmail: "pki@example.com",
          enableUpstreamRevocation: false
        }
      }
    } as never);

    expect(result.configuration).toEqual({
      dnsAppConnectionId: undefined,
      dnsProviderConfig: undefined,
      directoryUrl: "https://relay.example.com/directory",
      accountEmail: "pki@example.com",
      eabKid: undefined,
      eabHmacKey: undefined,
      dnsResolver: undefined,
      enableUpstreamRevocation: false
    });
  });
});

describe("AcmeCertificateAuthorityFns without DNS connection", () => {
  const tx = {} as Knex;
  const actor = { principal: { id: "user-1" }, org: { id: "org-1" } } as unknown as TActorContext;

  test("creates an ACME CA without DNS app connection and defaults enableUpstreamRevocation to true", async () => {
    const appConnectionDAL = { findById: vi.fn(), update: vi.fn() };
    const appConnectionService = { validateAppConnectionUsageById: vi.fn() };
    const externalCertificateAuthorityDAL = {
      create: vi.fn().mockResolvedValue({ id: "ext-1" }),
      update: vi.fn(),
      findOne: vi.fn()
    };
    const certificateAuthorityDAL = {
      create: vi.fn().mockResolvedValue({ id: "ca-1" }),
      transaction: vi.fn().mockImplementation(async (run: (trx: Knex) => Promise<unknown>) => run(tx)),
      findByIdWithAssociatedCa: vi.fn().mockResolvedValue({
        id: "ca-1",
        name: "acme-relay",
        projectId: "project-1",
        status: CaStatus.ACTIVE,
        enableDirectIssuance: false,
        hasDeleteProtection: false,
        externalCa: {
          id: "ext-1",
          caId: "ca-1",
          type: CaType.ACME,
          dnsAppConnectionId: null,
          credentials: null,
          configuration: {
            directoryUrl: "https://relay.example.com/directory",
            accountEmail: "pki@example.com",
            enableUpstreamRevocation: true
          }
        }
      }),
      updateById: vi.fn(),
      findWithAssociatedCa: vi.fn(),
      findById: vi.fn()
    };

    const fns = AcmeCertificateAuthorityFns({
      appConnectionDAL,
      appConnectionService,
      certificateAuthorityDAL,
      externalCertificateAuthorityDAL
    } as never);

    const created = await fns.createCertificateAuthority({
      name: "acme-relay",
      projectId: "project-1",
      status: CaStatus.ACTIVE,
      actor,
      configuration: {
        directoryUrl: "https://relay.example.com/directory",
        accountEmail: "pki@example.com"
      }
    });

    expect(appConnectionDAL.findById).not.toHaveBeenCalled();
    expect(appConnectionService.validateAppConnectionUsageById).not.toHaveBeenCalled();
    expect(externalCertificateAuthorityDAL.create).toHaveBeenCalledWith(
      expect.objectContaining({
        caId: "ca-1",
        dnsAppConnectionId: null,
        type: CaType.ACME,
        configuration: expect.objectContaining({
          directoryUrl: "https://relay.example.com/directory",
          accountEmail: "pki@example.com",
          enableUpstreamRevocation: true
        }) as unknown
      }),
      tx
    );
    expect(created.configuration.dnsAppConnectionId).toBeUndefined();
    expect(created.configuration.dnsProviderConfig).toBeUndefined();
    expect(created.configuration.enableUpstreamRevocation).toBe(true);
  });

  test("updates an ACME CA to clear DNS connection and preserve/update enableUpstreamRevocation", async () => {
    const appConnectionDAL = { findById: vi.fn(), update: vi.fn() };
    const appConnectionService = { validateAppConnectionUsageById: vi.fn() };
    const externalCertificateAuthorityDAL = {
      create: vi.fn(),
      update: vi.fn().mockResolvedValue(undefined),
      findOne: vi.fn().mockResolvedValue({
        caId: "ca-1",
        configuration: {
          directoryUrl: "https://relay.example.com/directory",
          accountEmail: "pki@example.com",
          eabHmacKey: "stored-hmac",
          enableUpstreamRevocation: false
        }
      })
    };
    const certificateAuthorityDAL = {
      create: vi.fn(),
      transaction: vi.fn().mockImplementation(async (run: (trx: Knex) => Promise<unknown>) => run(tx)),
      findByIdWithAssociatedCa: vi.fn().mockResolvedValue({
        id: "ca-1",
        name: "acme-relay",
        projectId: "project-1",
        status: CaStatus.ACTIVE,
        enableDirectIssuance: false,
        hasDeleteProtection: false,
        externalCa: {
          id: "ext-1",
          caId: "ca-1",
          type: CaType.ACME,
          dnsAppConnectionId: null,
          credentials: null,
          configuration: {
            directoryUrl: "https://relay.example.com/directory",
            accountEmail: "pki@example.com",
            eabHmacKey: "stored-hmac",
            enableUpstreamRevocation: false
          }
        }
      }),
      updateById: vi.fn(),
      findWithAssociatedCa: vi.fn(),
      findById: vi.fn()
    };

    const fns = AcmeCertificateAuthorityFns({
      appConnectionDAL,
      appConnectionService,
      certificateAuthorityDAL,
      externalCertificateAuthorityDAL
    } as never);

    const updated = await fns.updateCertificateAuthority({
      id: "ca-1",
      actor,
      configuration: {
        directoryUrl: "https://relay.example.com/directory",
        accountEmail: "pki@example.com",
        dnsAppConnectionId: null,
        dnsProviderConfig: null
      }
    });

    expect(appConnectionDAL.findById).not.toHaveBeenCalled();
    expect(externalCertificateAuthorityDAL.findOne).toHaveBeenCalledWith({ caId: "ca-1", type: CaType.ACME }, tx);
    expect(externalCertificateAuthorityDAL.update).toHaveBeenCalledWith(
      { caId: "ca-1", type: CaType.ACME },
      expect.objectContaining({
        dnsAppConnectionId: null,
        configuration: expect.objectContaining({
          eabHmacKey: "stored-hmac",
          enableUpstreamRevocation: false
        }) as unknown
      }),
      tx
    );
    expect(updated.configuration.enableUpstreamRevocation).toBe(false);
  });

  test("revokeCertificate skips upstream revocation when enableUpstreamRevocation is false", async () => {
    const certificateAuthorityDAL = {
      findByIdWithAssociatedCa: vi.fn().mockResolvedValue({
        id: "ca-1",
        name: "acme-relay",
        projectId: "project-1",
        status: CaStatus.ACTIVE,
        enableDirectIssuance: false,
        hasDeleteProtection: false,
        externalCa: {
          id: "ext-1",
          caId: "ca-1",
          type: CaType.ACME,
          dnsAppConnectionId: null,
          credentials: null,
          configuration: {
            directoryUrl: "https://relay.example.com/directory",
            accountEmail: "pki@example.com",
            enableUpstreamRevocation: false
          }
        }
      })
    };
    const certificateDAL = { findOneLiveFirst: vi.fn() };

    const fns = AcmeCertificateAuthorityFns({
      certificateAuthorityDAL,
      certificateDAL
    } as never);

    const result = await fns.revokeCertificate({
      caId: "ca-1",
      serialNumber: "01ab",
      reason: "UNSPECIFIED" as never
    });

    expect(result).toEqual({ alreadyRevoked: false });
    expect(certificateDAL.findOneLiveFirst).not.toHaveBeenCalled();
  });
});
