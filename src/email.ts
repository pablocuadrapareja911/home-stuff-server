// Envío del código de recuperación por email vía Resend.
//
// El código NUNCA se registra en logs ni se devuelve al cliente: solo se
// envía al email del usuario. Sin RESEND_API_KEY configurada, el envío está
// desactivado y `requestPasswordReset` se comporta como en el artefacto de
// Muse (código generado, sin canal de entrega; la app lo advierte).
//
// Nota de Resend: el remitente por defecto `onboarding@resend.dev` solo
// entrega al email del propietario de la cuenta Resend. Para enviar a
// cualquier usuario hay que verificar un dominio propio en Resend y ponerlo
// en RESEND_FROM (ver README.md).

export interface EmailConfig {
  apiKey: string;
  from: string;
}

export function emailConfigFromEnv(): EmailConfig | null {
  const apiKey = (process.env.RESEND_API_KEY ?? "").trim();
  if (!apiKey) return null;
  return {
    apiKey,
    from: (process.env.RESEND_FROM ?? "Home Stuff <onboarding@resend.dev>").trim(),
  };
}

export function isEmailConfigured(): boolean {
  return emailConfigFromEnv() !== null;
}

/** Envía el código de recuperación al email del usuario. Sin logs del código. */
export async function sendPasswordResetCode(
  config: EmailConfig,
  email: string,
  code: string,
): Promise<void> {
  // Timeout propio: sin él, una API de Resend lenta o inalcanzable
  // dejaría la petición de recuperación colgada (el fetch de Bun no
  // caduca solo). El código ya quedó guardado con hash antes de llamar
  // al hook, así que un fallo de envío solo significa que el usuario
  // tendrá que pedir otro código; nunca se devuelve el código.
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${config.apiKey}`,
      "Content-Type": "application/json",
    },
    signal: AbortSignal.timeout(15_000),
    body: JSON.stringify({
      from: config.from,
      to: [email],
      subject: "Tu código de recuperación de Home Stuff",
      text:
        `Has pedido restablecer tu contraseña de Home Stuff.\n\n` +
        `Tu código de recuperación es: ${code}\n\n` +
        `Caduca en 15 minutos. Si no lo has pedido tú, ignora este correo.`,
      html:
        `<p>Has pedido restablecer tu contraseña de Home Stuff.</p>` +
        `<p>Tu código de recuperación es: <strong>${escapeHtml(code)}</strong></p>` +
        `<p>Caduca en 15 minutos. Si no lo has pedido tú, ignora este correo.</p>`,
    }),
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    throw new Error(
      `Resend rechazó el envío (${res.status}): ${detail.slice(0, 200)}`,
    );
  }
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Aviso de cambio de seguridad. Sin códigos ni secretos. */
export async function sendSecurityNotice(
  config: EmailConfig,
  email: string,
  what: string,
): Promise<void> {
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${config.apiKey}`,
      "Content-Type": "application/json",
    },
    signal: AbortSignal.timeout(15_000),
    body: JSON.stringify({
      from: config.from,
      to: [email],
      subject: "Aviso de seguridad de Home Stuff",
      text: `Te avisamos de que ${what}.\n\nSi no has sido tú, cambia tu contraseña cuanto antes y revisa la verificación en dos pasos.`,
      html: `<p>Te avisamos de que ${escapeHtml(what)}.</p><p>Si no has sido tú, cambia tu contraseña cuanto antes y revisa la verificación en dos pasos.</p>`,
    }),
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    throw new Error(`Resend rechazó el envío (${res.status}): ${detail.slice(0, 200)}`);
  }
}
