globalThis.cosignerResponseError = async function cosignerResponseError(response) {
  const body = await response.json().catch(() => null);
  const message = body?.error?.message || body?.detail || `Backend returned HTTP ${response.status}.`;
  const kind = response.status === 404 ? "missing" : response.status === 422 ? "validation" : "http";
  return { kind, status: response.status, message, body };
};
