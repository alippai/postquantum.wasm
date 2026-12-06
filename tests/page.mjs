import { instantiateShake256 } from "../src/shake256.mjs";
import { suites, summarize, validateSuite } from "./validation.mjs";

const runButton = document.querySelector("#run");
const status = document.querySelector("#status");
const report = document.querySelector("#report");
const resultsBody = document.querySelector("#results");

async function fetchAsset(path) {
  const response = await fetch(new URL(`../${path}`, import.meta.url));
  if (!response.ok) throw new Error(`Could not load ${path} (HTTP ${response.status})`);
  return response;
}

function showResult(result) {
  const row = resultsBody.insertRow();
  const heading = document.createElement("th");
  heading.scope = "row";
  heading.textContent = result.label;
  row.append(heading);

  for (const value of [result.passed, result.failed, result.blocked, result.firstFailure || "—"]) {
    row.insertCell().textContent = value;
  }
}

async function runTests() {
  runButton.disabled = true;
  report.hidden = true;
  resultsBody.replaceChildren();
  status.dataset.state = "running";
  status.textContent = "Running NIST vectors…";

  try {
    const wasm = await fetchAsset("dist/shake256.wasm");
    const api = await instantiateShake256(await wasm.arrayBuffer());
    const responses = await Promise.all(suites.map(async ({ path }) => (await fetchAsset(path)).text()));
    const results = suites.map((suite, index) => validateSuite(api, suite, responses[index]));
    results.forEach(showResult);

    const { passed, failed, blocked } = summarize(results);
    status.dataset.state = failed || blocked ? "failed" : "passed";
    status.textContent = `${passed.toLocaleString()} passed · ${failed.toLocaleString()} failed · ${blocked.toLocaleString()} blocked`;
    report.hidden = false;
  } catch (error) {
    status.dataset.state = "error";
    status.textContent = `Test setup failed. ${error.message}`;
  } finally {
    runButton.disabled = false;
  }
}

runButton.addEventListener("click", runTests);
runTests();
