import { createAegisApp } from './app.js';

const PORT = Number(process.env.PORT) || 3000;

const { app } = await createAegisApp();

app.listen(PORT, () => {
  const llm = process.env.GEMINI_API_KEY?.trim() ? 'Gemini 4 Hydrogen (LIVE)' : 'Deterministic Guard (offline)';
  console.log(`\n  AegisMesh Zero-Trust Runtime Firewall`);
  console.log(`  Overview  -> http://localhost:${PORT}/`);
  console.log(`  Dashboard -> http://localhost:${PORT}/dashboard.html`);
  console.log(`  MCP Proxy -> POST http://localhost:${PORT}/api/mcp`);
  console.log(`  Stage 4   -> ${llm}\n`);
});
