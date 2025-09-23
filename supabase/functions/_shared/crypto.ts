export async function getKey() {
  const b64 = Deno.env.get("OAUTH_ENC_KEY");
  if (!b64) {
    throw new Error("OAUTH_ENC_KEY environment variable is not set");
  }
  
  try {
    // Validate base64 format before decoding
    if (!/^[A-Za-z0-9+/=]+$/.test(b64)) {
      throw new Error("OAUTH_ENC_KEY is not valid base64 format");
    }
    
    const raw = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
    return await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt","decrypt"]);
  } catch (error) {
    console.error("Failed to decode OAUTH_ENC_KEY:", error.message);
    throw new Error(`Invalid encryption key: ${error.message}`);
  }
}

export async function encrypt(text: string) {
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await getKey();
    const enc = new TextEncoder().encode(text);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc));
    
    // Convert to base64 safely
    const ivB64 = btoa(String.fromCharCode(...iv));
    const ctB64 = btoa(String.fromCharCode(...ct));
    
    return ivB64 + "." + ctB64;
  } catch (error) {
    console.error("Encryption failed:", error.message);
    throw new Error(`Encryption error: ${error.message}`);
  }
}

export async function decrypt(payload: string) {
  try {
    if (!payload || !payload.includes(".")) {
      throw new Error("Invalid encrypted payload format");
    }
    
    const [ivb, ctb] = payload.split(".");
    if (!ivb || !ctb) {
      throw new Error("Missing IV or ciphertext in payload");
    }
    
    // Validate base64 format before decoding
    if (!/^[A-Za-z0-9+/=]+$/.test(ivb) || !/^[A-Za-z0-9+/=]+$/.test(ctb)) {
      throw new Error("Invalid base64 format in encrypted payload");
    }
    
    const iv = Uint8Array.from(atob(ivb), c => c.charCodeAt(0));
    const ct = Uint8Array.from(atob(ctb), c => c.charCodeAt(0));
    const key = await getKey();
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
    return new TextDecoder().decode(pt);
  } catch (error) {
    console.error("Decryption failed:", error.message, "payload length:", payload?.length || 0);
    throw new Error(`Decryption error: ${error.message}`);
  }
}