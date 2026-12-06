const runButton = document.querySelector("#run");
const status = document.querySelector("#status");
const results = document.querySelector("#results");
const groups = Array.from(results.querySelectorAll(".cards"));
const checks = document.querySelector("#checks");
const size = document.querySelector("#size");
const setup = document.querySelector("#setup");
const shortNumber = new Intl.NumberFormat(undefined, { maximumSignificantDigits: 3 });

function duration(ms) {
  if (ms === 0) return "Below timer resolution";
  if (ms < 1) return `${shortNumber.format(ms * 1_000)} µs`;
  return `${shortNumber.format(ms)} ms`;
}

function setStatus(state, message) {
  status.dataset.state = state;
  status.textContent = message;
}

function addResult({ name, group, detail, timings }) {
  const card = document.createElement("article");
  card.className = "card";
  const heading = document.createElement("h3");
  heading.textContent = name;
  const verdict = document.createElement("p");
  verdict.className = timings ? "verdict" : "verdict failed";
  verdict.textContent = timings ? detail : `Failed · ${detail}`;
  card.append(heading, verdict);

  if (timings) {
    const list = document.createElement("dl");
    list.className = "timings";
    for (const [operation, ms] of timings) {
      const row = document.createElement("div");
      const label = document.createElement("dt");
      const value = document.createElement("dd");
      label.textContent = operation;
      value.textContent = duration(ms);
      row.append(label, value);
      list.append(row);
    }
    card.append(list);
  }
  document.getElementById(group).append(card);
  results.hidden = false;
}

function runBenchmarks() {
  runButton.disabled = true;
  results.hidden = true;
  for (const group of groups) group.replaceChildren();
  checks.textContent = size.textContent = setup.textContent = "—";
  setStatus("running", "Loading WebAssembly…");

  let worker;
  let passed = 0;
  let failed = 0;

  function finish(state, message) {
    worker?.terminate();
    setStatus(state, message);
    runButton.textContent = "Run again";
    runButton.disabled = false;
  }

  try {
    worker = new Worker(new URL("./benchmark-worker.mjs", import.meta.url), { type: "module" });
    worker.addEventListener("message", ({ data }) => {
      switch (data.type) {
        case "setup":
          size.textContent = `${shortNumber.format(data.bytes / 1024)} KiB`;
          setup.textContent = duration(data.ms);
          break;
        case "running":
          setStatus("running", `Running ${data.name} (${data.index} of ${data.total})…`);
          break;
        case "result":
          addResult(data);
          if (data.timings) passed++;
          else failed++;
          checks.textContent = `${passed} / ${data.total}`;
          break;
        case "done":
          finish(failed ? "failed" : "passed", failed
            ? `${passed} passed · ${failed} failed`
            : `All ${passed} algorithms passed`);
          break;
        case "error":
          finish("error", data.message);
          break;
      }
    });
    worker.addEventListener("error", event => {
      finish("error", event.message || "Could not load the benchmark worker.");
    });
  } catch (error) {
    finish("error", error.message);
  }
}

runButton.addEventListener("click", runBenchmarks);
runButton.disabled = false;
