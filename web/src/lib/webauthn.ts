export function isWebAuthnSupported(): boolean {
  return typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;
}

export function b64uToBuf(str: string): ArrayBuffer {
  const pad = "=".repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out.buffer;
}

export function bufToB64u(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function prepCreationOptions(raw: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  const pk = structuredClone(raw) as unknown as PublicKeyCredentialCreationOptions & {
    challenge: unknown;
    user: { id: unknown };
    excludeCredentials?: Array<{ id: unknown; type: PublicKeyCredentialType; transports?: AuthenticatorTransport[] }>;
  };
  pk.challenge = b64uToBuf(String(pk.challenge));
  if (pk.user?.id) {
    pk.user.id = b64uToBuf(String(pk.user.id));
  }
  if (Array.isArray(pk.excludeCredentials)) {
    pk.excludeCredentials = pk.excludeCredentials.map((c) => ({
      ...c,
      id: b64uToBuf(String(c.id)),
    }));
  }
  return pk;
}

export function serializeAttestation(cred: PublicKeyCredential) {
  const resp = cred.response as AuthenticatorAttestationResponse;
  const transports = typeof resp.getTransports === "function" ? resp.getTransports() : [];
  return {
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment || undefined,
    response: {
      clientDataJSON: bufToB64u(resp.clientDataJSON),
      attestationObject: bufToB64u(resp.attestationObject),
      transports,
    },
  };
}

export function prepRequestOptions(raw: Record<string, unknown>): PublicKeyCredentialRequestOptions {
  const pk = structuredClone(raw) as unknown as PublicKeyCredentialRequestOptions & {
    challenge: unknown;
    allowCredentials?: Array<{ id: unknown; type: PublicKeyCredentialType; transports?: AuthenticatorTransport[] }>;
  };
  pk.challenge = b64uToBuf(String(pk.challenge));
  if (Array.isArray(pk.allowCredentials)) {
    pk.allowCredentials = pk.allowCredentials.map((c) => ({
      ...c,
      id: b64uToBuf(String(c.id)),
    }));
  }
  return pk;
}

export function serializeAssertion(cred: PublicKeyCredential) {
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment || undefined,
    response: {
      clientDataJSON: bufToB64u(resp.clientDataJSON),
      authenticatorData: bufToB64u(resp.authenticatorData),
      signature: bufToB64u(resp.signature),
      userHandle: resp.userHandle ? bufToB64u(resp.userHandle) : undefined,
    },
  };
}
