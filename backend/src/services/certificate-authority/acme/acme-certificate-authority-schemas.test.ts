import { describe, expect, it } from "vitest";

import { CaStatus, CaType } from "../certificate-authority-enums";
import { AcmeDnsProvider } from "./acme-certificate-authority-enums";
import {
  AcmeCertificateAuthorityConfigurationSchema,
  SanitizedAcmeCertificateAuthoritySchema
} from "./acme-certificate-authority-schemas";

const baseConfiguration = {
  dnsAppConnectionId: "4b6b6f4e-6f8a-4a43-9d07-2c4a0a6c2d11",
  directoryUrl: "https://acme-v02.api.letsencrypt.org/directory",
  accountEmail: "pki@example.com"
};

describe("AcmeCertificateAuthorityConfigurationSchema", () => {
  it("still requires a hosted zone for providers that cannot detect it", () => {
    for (const provider of Object.values(AcmeDnsProvider).filter((value) => value !== AcmeDnsProvider.Rfc2136)) {
      const result = AcmeCertificateAuthorityConfigurationSchema.safeParse({
        ...baseConfiguration,
        dnsProviderConfig: { provider, hostedZoneId: " " }
      });
      expect(result.success, provider).toBe(false);
      expect(result.error?.issues[0].path).toEqual(["dnsProviderConfig", "hostedZoneId"]);
    }
  });

  it("requires the zone field for every provider, including RFC 2136", () => {
    expect(
      AcmeCertificateAuthorityConfigurationSchema.safeParse({
        ...baseConfiguration,
        dnsProviderConfig: { provider: AcmeDnsProvider.Rfc2136 }
      }).success
    ).toBe(false);
    expect(
      AcmeCertificateAuthorityConfigurationSchema.safeParse({
        ...baseConfiguration,
        dnsProviderConfig: { provider: AcmeDnsProvider.Cloudflare }
      }).success
    ).toBe(false);
  });

  it("lets RFC 2136 leave the zone empty for detection", () => {
    const result = AcmeCertificateAuthorityConfigurationSchema.safeParse({
      ...baseConfiguration,
      dnsProviderConfig: { provider: AcmeDnsProvider.Rfc2136, hostedZoneId: "" }
    });
    expect(result.success).toBe(true);
  });

  it("allows omitting or nulling DNS configuration for ACME relays", () => {
    expect(
      AcmeCertificateAuthorityConfigurationSchema.safeParse({
        directoryUrl: baseConfiguration.directoryUrl,
        accountEmail: baseConfiguration.accountEmail
      }).success
    ).toBe(true);

    expect(
      AcmeCertificateAuthorityConfigurationSchema.safeParse({
        directoryUrl: baseConfiguration.directoryUrl,
        accountEmail: baseConfiguration.accountEmail,
        dnsAppConnectionId: null,
        dnsProviderConfig: null
      }).success
    ).toBe(true);
  });

  it("rejects half-configured DNS settings", () => {
    const missingProvider = AcmeCertificateAuthorityConfigurationSchema.safeParse({
      ...baseConfiguration
    });
    expect(missingProvider.success).toBe(false);
    expect(missingProvider.error?.issues[0].path).toEqual(["dnsProviderConfig"]);

    const missingConnection = AcmeCertificateAuthorityConfigurationSchema.safeParse({
      directoryUrl: baseConfiguration.directoryUrl,
      accountEmail: baseConfiguration.accountEmail,
      dnsProviderConfig: { provider: AcmeDnsProvider.Cloudflare, hostedZoneId: "zone-1" }
    });
    expect(missingConnection.success).toBe(false);
    expect(missingConnection.error?.issues[0].path).toEqual(["dnsAppConnectionId"]);
  });

  it("accepts enableUpstreamRevocation and omits eabHmacKey in sanitized responses", () => {
    const parsed = AcmeCertificateAuthorityConfigurationSchema.safeParse({
      directoryUrl: baseConfiguration.directoryUrl,
      accountEmail: baseConfiguration.accountEmail,
      eabKid: "kid-1",
      eabHmacKey: "secret-hmac",
      enableUpstreamRevocation: false
    });
    expect(parsed.success).toBe(true);
    if (parsed.success) {
      expect(parsed.data.enableUpstreamRevocation).toBe(false);
    }

    const sanitized = SanitizedAcmeCertificateAuthoritySchema.parse({
      id: "11111111-1111-4111-8111-111111111111",
      projectId: "project-1",
      name: "acme-relay",
      status: CaStatus.ACTIVE,
      enableDirectIssuance: false,
      hasDeleteProtection: false,
      type: CaType.ACME,
      configuration: {
        directoryUrl: baseConfiguration.directoryUrl,
        accountEmail: baseConfiguration.accountEmail,
        eabKid: "kid-1",
        eabHmacKey: "secret-hmac",
        enableUpstreamRevocation: false
      }
    });

    expect(sanitized.configuration).toEqual({
      directoryUrl: baseConfiguration.directoryUrl,
      accountEmail: baseConfiguration.accountEmail,
      eabKid: "kid-1",
      enableUpstreamRevocation: false
    });
    expect("eabHmacKey" in sanitized.configuration).toBe(false);
  });
});
