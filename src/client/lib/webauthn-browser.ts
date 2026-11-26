function b64UrlToBytes(b64url: string): Uint8Array {
  const padded =
    b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64Url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    Boolean(navigator.credentials)
  );
}

export async function registerPasskeyInBrowser(nickname: string): Promise<void> {
  if (!isWebAuthnSupported()) {
    throw new Error("WebAuthn Passkeys are not supported in this browser.");
  }

  const optRes = await fetch("/api/auth/passkeys/register/options", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ nickname }),
  });
  const optData = (await optRes.json().catch(() => ({}))) as {
    error?: string;
    challengeId?: string;
    options?: {
      challenge: string;
      rp: { id: string; name: string };
      user: { id: string; name: string; displayName: string };
      pubKeyCredParams: PublicKeyCredentialParameters[];
      timeout: number;
      attestation: AttestationConveyancePreference;
      authenticatorSelection: AuthenticatorSelectionCriteria;
      excludeCredentials?: Array<{ type: "public-key"; id: string }>;
    };
  };
  if (!optRes.ok || !optData.challengeId || !optData.options) {
    throw new Error(optData.error ?? "Unable to begin passkey registration");
  }

  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: b64UrlToBytes(optData.options.challenge) as unknown as BufferSource,
      rp: optData.options.rp,
      user: {
        id: b64UrlToBytes(optData.options.user.id) as unknown as BufferSource,
        name: optData.options.user.name,
        displayName: optData.options.user.displayName,
      },
      pubKeyCredParams: optData.options.pubKeyCredParams,
      timeout: optData.options.timeout,
      attestation: optData.options.attestation,
      authenticatorSelection: optData.options.authenticatorSelection,
      excludeCredentials: (optData.options.excludeCredentials ?? []).map((e) => ({
        type: "public-key" as const,
        id: b64UrlToBytes(e.id) as unknown as BufferSource,
      })),
    },
  })) as PublicKeyCredential | null;

  if (!cred) throw new Error("Passkey creation was cancelled.");
  const response = cred.response as AuthenticatorAttestationResponse;

  const verifyRes = await fetch("/api/auth/passkeys/register/verify", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      challengeId: optData.challengeId,
      nickname,
      attestationObject: bytesToB64Url(response.attestationObject),
      clientDataJSON: bytesToB64Url(response.clientDataJSON),
      transports: typeof response.getTransports === "function" ? response.getTransports() : [],
    }),
  });
  const verifyData = (await verifyRes.json().catch(() => ({}))) as { error?: string };
  if (!verifyRes.ok) {
    throw new Error(verifyData.error ?? "Passkey registration verification failed");
  }
}

export async function runPasskeyAssertionInBrowser(
  mode: "login" | "step_up",
  email?: string
): Promise<void> {
  if (!isWebAuthnSupported()) {
    throw new Error("WebAuthn Passkeys are not supported in this browser.");
  }

  const basePath = mode === "login" ? "/api/auth/passkeys/login" : "/api/auth/passkeys/step-up";
  const optRes = await fetch(`${basePath}/options`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(email ? { email } : {}),
  });
  const optData = (await optRes.json().catch(() => ({}))) as {
    error?: string;
    challengeId?: string;
    options?: {
      challenge: string;
      rpId: string;
      timeout: number;
      userVerification: UserVerificationRequirement;
      allowCredentials?: Array<{ type: "public-key"; id: string }>;
    };
  };
  if (!optRes.ok || !optData.challengeId || !optData.options) {
    throw new Error(optData.error ?? "Unable to begin passkey verification");
  }

  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: b64UrlToBytes(optData.options.challenge) as unknown as BufferSource,
      rpId: optData.options.rpId,
      timeout: optData.options.timeout,
      userVerification: optData.options.userVerification,
      allowCredentials: (optData.options.allowCredentials ?? []).map((a) => ({
        type: "public-key" as const,
        id: b64UrlToBytes(a.id) as unknown as BufferSource,
      })),
    },
  })) as PublicKeyCredential | null;

  if (!cred) throw new Error("Passkey verification was cancelled.");
  const response = cred.response as AuthenticatorAssertionResponse;

  const verifyRes = await fetch(`${basePath}/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      challengeId: optData.challengeId,
      credentialId: bytesToB64Url(cred.rawId),
      authenticatorData: bytesToB64Url(response.authenticatorData),
      clientDataJSON: bytesToB64Url(response.clientDataJSON),
      signature: bytesToB64Url(response.signature),
    }),
  });
  const verifyData = (await verifyRes.json().catch(() => ({}))) as { error?: string };
  if (!verifyRes.ok) {
    throw new Error(verifyData.error ?? "Passkey verification failed");
  }
}
