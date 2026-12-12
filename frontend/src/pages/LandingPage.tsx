import {
  ArrowRight, ArrowUp, ArrowUpRight, Check, ChevronDown, Copy, Download, FileText,
  GitBranch, Monitor, ShieldCheck, Terminal,
} from "lucide-react";
import { useState } from "react";
import { StratigraphicBlock } from "../components/StratigraphicBlock";
import { WellLogTrackViewer } from "../components/WellLogTrackViewer";
import { downloadFile } from "../workspaces/auditExports";
import { demoLogs, demoWells, theiaCoverage } from "../workspaces/demoData";
import { workspaces } from "../workspaces/routes";

const repo = "https://github.com/auwalmusa/petrovault-qa";
const offlineGuide = `${repo}/blob/main/deploy/AIRGAP_INSTALL.md`;
const commands = `git clone ${repo}.git
cd petrovault-qa
python deploy/scripts/init_secrets.py
pwsh deploy/scripts/build_images.ps1 -Version 1.0.0
cd deploy
$env:COMPOSE_FILE = "docker-compose.prod.yml"
docker compose up -d --no-build --pull never`;

const title = "PetroVault-QA: Air-Gapped Petrophysical Assurance & Preflight QA Workbench";
const doi = "10.5281/zenodo.25076662";
const bibtex = `@software{musa_petrovault_2026,
  author = {Musa, Auwal},
  title = {{${title.replace("&", "\\&")}}},
  year = {2026},
  version = {1.0.0},
  publisher = {Zenodo},
  doi = {${doi}},
  url = {https://doi.org/${doi}}
}
`;

const theia = demoWells[0];
const grades = {
  A: "Production use",
  B: "Production with monitoring",
  C: "Research and validation only",
  D: "Training or certification blocked",
};

const descriptions = {
  "/ingest": "Canonical LAS mnemonic mapping, physical-bounds checks, washout screening, and Assurance Grades (A to D).",
  "/well-logs": "Synchronized multi-track wireline inspection (GR, RHOB, NPHI, DT, RES) with predicted TOC and 90% conformal bands (lower bound, prediction, upper bound).",
  "/experiments": "Side-by-side comparison of random-split vs. Leave-One-Well-Out (LOWO) validation and physical TreeSHAP feature attributions.",
  "/audit": "Append-only SHA-256 hash-chained ledger, Ed25519 signed QA certificates, and standalone reproducible Python script export.",
};

const questions = [
  ["Does well-log data leave our network?",
    "No. The browser preview uses bundled data and disables uploads. Custom LAS uploads and model training run on your own network in Live mode with Docker."],
  ["Do I need to write code?",
    "No. Once the local instance is running, you can inspect logs, run validation, and export results in your browser."],
  ["How is prediction uncertainty quantified?",
    "Held-out calibration errors set the width of 90% conformal bands (lower bound, prediction, upper bound). Actual coverage can fall below 90% on a new well, as it does on Theia_1."],
  ["Is it aligned with OSDU conventions?",
    "Yes. PetroVault-QA stores OSDU-aligned metadata in Parquet files. Connecting to an OSDU deployment requires an integration adapter."],
  ["Is PetroVault-QA free and open source?",
    "Yes. The MIT License allows you to use, modify, and distribute the software with its copyright and license notice."],
] as const;

function CopyButton({ value, label }: { value: string; label: string }) {
  const [state, setState] = useState<"ready" | "copied" | "manual">("ready");
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setState("copied");
    } catch {
      setState("manual");
    }
  }
  return (
    <>
      <button type="button" className="button button-secondary" onClick={() => { void copy(); }}
        onBlur={() => { if (state === "copied") setState("ready"); }}>
        {state === "copied" ? <Check size={16} /> : <Copy size={16} />}
        <span aria-live="polite">{state === "copied" ? "Copied" : label}</span>
      </button>
      {state === "manual" && <textarea className="session-input w-full" aria-label="Select and copy manually"
        readOnly rows={5} onFocus={(event) => { event.target.select(); }} value={value} />}
    </>
  );
}

function Masthead() {
  return (
    <header className="site-head">
      <div className="site-width">
        <a href="#top" className="site-brand">
          <svg width="36" height="38" viewBox="0 0 36 38" aria-hidden="true">
            <path fill="var(--color-accent)" d="M1 10 18 1l17 9-17 9zM1 13l16 8.5V28L1 19.5zM1 22.5 17 31v6L1 28.5z" />
            <path fill="currentColor" d="M35 13 19 21.5V28l16-8.5zM35 22.5 19 31v6l16-8.5z" />
          </svg>
          PetroVault-QA
        </a>
        <nav aria-label="Main">
          <a href="#preview">Preview</a>
          <a href="#deploy">Deploy</a>
          <a href="#workflow">Workflow</a>
          <a href="#cite">Cite</a>
          <a href="#qa">Q&amp;A</a>
          <a href={repo} className="repo-link"><GitBranch size={17} /> GitHub <ArrowUpRight size={15} /></a>
        </nav>
      </div>
    </header>
  );
}

function Deploy() {
  return (
    <section className="site-section" id="deploy">
      <div className="site-width">
        <div className="section-heading">
          <h2>Run PetroVault-QA locally</h2>
          <ul className="release-info">
            <li>Version 1.0.0</li><li>December 2026</li><li className="stable">Stable</li>
            <li><a href={`${repo}/blob/main/LICENSE`}>MIT License</a></li>
          </ul>
        </div>
        <div className="site-grid">
          <article className="setup-card">
            <div className="setup-heading">
              <Terminal size={27} />
              <div><h3>Docker Desktop</h3><p>Windows / macOS / Linux</p></div>
            </div>
            <pre><code>{commands}</code></pre>
            <div className="site-actions">
              <CopyButton value={commands} label="Copy PowerShell commands" />
              <a className="doc-link" href={`${repo}/blob/main/deploy/README.md#local-production-profile-run-docker-desktop--linux`}>
                Docker Compose docs <ArrowUpRight size={16} />
              </a>
            </div>
          </article>
          <article className="setup-card">
            <div className="setup-heading">
              <Monitor size={27} />
              <div><h3>Air-Gapped Windows Installer</h3><p>Offline Bundle</p></div>
            </div>
            <pre><code>petrovault-airgap-1.0.0.install_airgap.ps1</code></pre>
            <h4><ShieldCheck size={19} /> Ed25519 signature verification</h4>
            <p>Obtain the installer and release public key through a trusted channel. The installer checks the signed manifest and file hashes before extraction.</p>
            <div className="site-actions">
              <a className="doc-link" href={`${offlineGuide}#install-compose`}>Offline installation <ArrowUpRight size={16} /></a>
              <a className="doc-link" href={`${offlineGuide}#what-you-receive`}>SHA-256 checksums <ArrowUpRight size={16} /></a>
            </div>
          </article>
        </div>
      </div>
    </section>
  );
}

function Preview() {
  const [{ logs, toc }] = useState(() => demoLogs(theia));
  const samples = logs.length.toLocaleString("en-US");
  return (
    <section className="site-section" id="preview">
      <div className="site-width">
        <div className="section-heading">
          <h2>Well Logs / {theia.id}</h2>
          <div className="site-actions">
            <span className="badge" data-grade={theia.grade}>Demo grade {theia.grade}</span>
            Goldwyer Formation · {samples} samples
          </div>
        </div>
        <figure>
          <div className="preview-chart">
            <WellLogTrackViewer logs={logs} toc={toc} splitPorosity />
          </div>
          <figcaption>PetroVault-QA v1.0.0 inspecting real open-access Goldwyer Formation wireline logs ({theia.id}: {samples} depth samples; {theiaCoverage.hits}/{theiaCoverage.total} = {theiaCoverage.display} blind-well coverage).</figcaption>
        </figure>
        <h3 className="grade-heading">Assurance Grades</h3>
        <ul className="grade-list">
          {Object.entries(grades).map(([grade, meaning]) => (
            <li key={grade}><span data-grade={grade}>{grade}</span>{meaning}</li>
          ))}
        </ul>
      </div>
    </section>
  );
}

function Citation() {
  return (
    <section className="site-section" id="cite">
      <div className="site-width citation-grid">
        <div className="paper-preview" aria-hidden="true">
          <div className="paper-sheet">
            <small>Preprint</small>
            <strong>PetroVault-QA</strong>
            <span>Auwal Musa</span>
            <div className="paper-columns" />
          </div>
        </div>
        <div>
          <h2>Read &amp; Cite</h2>
          <p className="citation-text">Musa, A. (2026). {title} (Version 1.0.0) [Software]. Zenodo.</p>
          <p>Zenodo DOI: <a className="doc-link" href={`https://doi.org/${doi}`}>{doi}</a></p>
          <p>EarthArXiv preprint: Link pending</p>
          <div className="site-actions">
            <CopyButton label="Copy BibTeX" value={bibtex} />
            <button className="button button-primary" type="button"
              onClick={() => { downloadFile(new Blob([bibtex], { type: "application/x-bibtex" }), "petrovault-qa-1.0.0.bib"); }}>
              <Download size={16} /> Download .bib
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}

export function LandingPage() {
  return (
    <div id="top" className="landing">
      <a href="#main-content" className="skip-link">Skip to content</a>
      <Masthead />
      <main id="main-content">
        <section className="site-width hero">
          <div>
            <h1>PetroVault-QA</h1>
            <p className="subtitle">On-Premise Petrophysical Assurance Workbench</p>
            <p className="summary">Open-source software for preflight well-log quality assurance, leakage-controlled blind-well TOC modeling, and cryptographic audit logging. Runs locally behind corporate firewalls with zero cloud data transfer.</p>
            <div className="site-actions">
              <a className="button button-primary" href="/ingest">Try Browser Preview <ArrowRight size={18} /></a>
              <a className="button button-secondary" href="#cite"><FileText size={17} /> Read the Preprint</a>
            </div>
          </div>
          <StratigraphicBlock />
        </section>
        <Deploy />
        <Preview />
        <section className="site-section" id="workflow">
          <div className="site-width">
            <h2>Four connected workspaces</h2>
            <div className="site-grid">
              {workspaces.map(({ icon: Icon, label, path }, i) => (
                <article key={path} className="workflow-step">
                  <Icon size={23} />
                  <div><h3>{label}</h3><p>{descriptions[path]}</p></div>
                  <span aria-hidden="true">0{i + 1}</span>
                </article>
              ))}
            </div>
          </div>
        </section>
        <Citation />
        <section className="site-section" id="qa">
          <div className="site-width questions">
            <h2>Good to Know</h2>
            <div>
              {questions.map(([question, answer]) => (
                <details key={question}>
                  <summary>{question}<ChevronDown size={18} /></summary>
                  <p>{answer}</p>
                </details>
              ))}
            </div>
          </div>
        </section>
      </main>
      <footer>
        <div className="site-width">
          <span>Auwal Musa, PhD, CChem MRSC | UWE Bristol</span>
          <nav aria-label="Footer">
            <a href={repo}>GitHub</a>
            <a href={`${repo}#documentation`}>Docs</a>
            <a href="#top">Back to top <ArrowUp size={15} /></a>
          </nav>
        </div>
      </footer>
    </div>
  );
}
