// The macOS CI job starts the system SafariDriver on loopback.
export async function openSafariSession() {
  async function command(method, path, body) {
    const response = await fetch(`http://127.0.0.1:4444${path}`, {
      method,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const { value } = await response.json();
    if (!response.ok) throw new Error(`SafariDriver ${method} ${path}: ${value.message}`);
    return value;
  }

  const { sessionId } = await command("POST", "/session", {
    capabilities: { alwaysMatch: { browserName: "Safari", timeouts: { script: 90_000 } } },
  });
  const session = `/session/${sessionId}`;
  return {
    goto: url => command("POST", session + "/url", { url }),
    evaluate: (fn, ...args) => command("POST", session + "/execute/sync", {
      script: `return (${fn.toString()})(...arguments)`, args,
    }),
    close: () => command("DELETE", session),
  };
}
