---
hide:
  - navigation
  - toc
---


<section class="hb-landing" aria-labelledby="hb-hero-title">
  <div class="hb-hero-layout">
    <div class="hb-hero-copy">
      <div class="hb-eyebrow"><span class="hb-status-dot" aria-hidden="true"></span> HAIBOX / 0.1.0 alpha / Docker-native</div>
      <h1 id="hb-hero-title" class="hb-hero-title">Your pentest lab.<span class="hb-highlight">In a box.</span></h1>
      <p class="hb-hero-desc">
        Six curated security toolkits. Separate engagement workspaces.
        A practical, manual-first workstation for authorized security testing,
        with isolated networking by default.
      </p>
      <div class="hb-hero-actions">
        <a class="hb-btn hb-btn-primary" href="user-guide/">Get started <span aria-hidden="true">&#8594;</span></a>
        <a class="hb-btn hb-btn-secondary" href="#toolkits">Explore toolkits</a>
        <a class="hb-btn hb-btn-secondary" href="https://github.com/0xSSfL/haibox" target="_blank" rel="noopener noreferrer">GitHub <span aria-hidden="true">&#8599;</span></a>
      </div>
      <div class="hb-feature-notes" aria-label="Project highlights">
        <span><svg viewBox="0 0 16 16" aria-hidden="true"><path d="m3 8 3 3 7-7"/></svg> Docker on Linux</span>
        <span><svg viewBox="0 0 16 16" aria-hidden="true"><path d="m3 8 3 3 7-7"/></svg> Persistent workspaces</span>
        <span><svg viewBox="0 0 16 16" aria-hidden="true"><path d="m3 8 3 3 7-7"/></svg> 6 toolkits</span>
      </div>
    </div>

    <div class="hb-hero-visual">
      <div class="hb-visual-glow" aria-hidden="true"></div>
      <div class="hb-cube-stage" aria-hidden="true">
        <div class="hb-cube-orbit"></div>
        <div class="hb-cube">
          <div class="hb-cube-face hb-cube-front"><img src="assets/haibox-mark.png" alt="" loading="lazy"></div>
          <div class="hb-cube-face hb-cube-back"></div>
          <div class="hb-cube-face hb-cube-right"></div>
          <div class="hb-cube-face hb-cube-left"></div>
          <div class="hb-cube-face hb-cube-top"></div>
          <div class="hb-cube-face hb-cube-bottom"></div>
        </div>
      </div>
      <div class="hb-terminal" role="img" aria-label="Illustrative terminal preview showing the HAIBOX doctor, image build, engagement creation, and shell workflow. These are examples, not live results.">
        <div class="hb-terminal-head">
          <span class="hb-terminal-dots" aria-hidden="true"><i></i><i></i><i></i></span>
          <span class="hb-terminal-caption">haibox / local workstation</span>
          <span class="hb-terminal-preview">DEMO</span>
        </div>
        <div class="hb-terminal-body" aria-hidden="true">
          <div class="hb-terminal-line"><span class="hb-comment"># Illustrative workflow (not live output)</span></div>
          <div class="hb-terminal-line"><span class="hb-prompt">$</span>haibox doctor</div>
          <div class="hb-terminal-line"><span class="hb-output">&gt; review Docker context and host requirements</span></div>
          <div class="hb-terminal-line"><span class="hb-prompt">$</span>haibox image build <span class="hb-cyan">web-security</span></div>
          <div class="hb-terminal-line"><span class="hb-output">&gt; builds a pinned toolkit image locally</span></div>
          <div class="hb-terminal-line"><span class="hb-prompt">$</span>haibox engagement init demo <span class="hb-cyan">--profile web-security --allow-empty-scope</span></div>
          <div class="hb-terminal-line"><span class="hb-output">&gt; create an offline lab workspace</span></div>
          <div class="hb-terminal-line"><span class="hb-prompt">$</span>haibox shell <span class="hb-terminal-caret" aria-hidden="true"></span></div>
        </div>
        <div class="hb-terminal-foot">Offline by default &middot; illustrative demo &middot; no commands executed</div>
      </div>
    </div>
  </div>
  <div class="hb-landing-alpha"><span aria-hidden="true">&#9888;</span><span><strong>Alpha software.</strong> External target routing, VPN routing, and the kill switch are not implemented. AI and graphical workstation features are not implemented, and image scans retain unresolved HIGH findings. <a href="verification-status/">View verification status</a>.</span></div>
</section>

---

<div class="section-header" id="features">
  <div class="section-tag">Security Architecture</div>
  <h2 class="section-title">Designed for Isolation. Scoped Access Is Experimental.</h2>
  <p class="section-desc">HAIBOX separates host data and applies deny-by-default runner profiles. Scope matchers do not yet enforce every network path.</p>
</div>

<div class="feature-grid">

  <div class="feature-card">
    <div class="feature-icon-wrapper">
      <svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#security-shield"></use></svg>
    </div>
    <h3>Deny-by-Default Runners</h3>
    <p>Non-root user (UID 65534), read-only root filesystem, dropped capabilities, no privileged mode, and no Docker socket pass-through.</p>
  </div>

  <div class="feature-card">
    <div class="feature-icon-wrapper">
      <svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#security-folder"></use></svg>
    </div>
    <h3>Host-Only Data Boundary</h3>
    <p>Secrets, evidence, reports, and audit logs live exclusively on the host. Only <code>workspace/</code> is mounted writable inside the runner.</p>
  </div>

  <div class="feature-card">
    <div class="feature-icon-wrapper">
      <svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#security-audit"></use></svg>
    </div>
    <h3>Tamper-Evident Audit Trail</h3>
    <p>Every container lifecycle event, shell session, and command execution is logged to a hash-chained SHA-256 host ledger with instant verification.</p>
  </div>

  <div class="feature-card">
    <div class="feature-icon-wrapper">
      <svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#security-network"></use></svg>
    </div>
    <h3>Isolated Network Default</h3>
    <p>Default engagements use Docker isolated gateway mode and have no external connectivity to the LAN or internet.</p>
  </div>

</div>

---

<div class="section-header" id="toolkits">
  <div class="section-tag">Curated Toolkits</div>
  <h2 class="section-title">Choose Your Security Toolkit</h2>
  <p class="section-desc">Six reproducible image variants built with pinned manifests, Debian snapshots, and tool verification checks.</p>
</div>

<div class="toolkit-grid">

  <!-- Core -->
  <article class="toolkit-card" data-image="core">
    <div class="toolkit-card-header">
      <div class="toolkit-icon-title">
        <div class="toolkit-icon"><svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#toolkit-core"></use></svg></div>
        <h3>core</h3>
      </div>
      <span class="toolkit-badge badge-active">Active</span>
    </div>
    <div class="toolkit-desc">Base container with minimal triage utilities, shell environment, and diagnostic tools.</div>
    <div class="toolkit-tools-label">Included Tools</div>
    <div class="toolkit-tags">
      <span class="toolkit-tag">bash</span>
      <span class="toolkit-tag">curl</span>
      <span class="toolkit-tag">netcat</span>
      <span class="toolkit-tag">git</span>
      <span class="toolkit-tag">jq</span>
      <span class="toolkit-tag">file</span>
    </div>
    <div class="toolkit-code">haibox image build core</div>
  </article>

  <!-- Web Security -->
  <article class="toolkit-card" data-image="web-security">
    <div class="toolkit-card-header">
      <div class="toolkit-icon-title">
        <div class="toolkit-icon"><svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#toolkit-web"></use></svg></div>
        <h3>web-security</h3>
      </div>
      <span class="toolkit-badge badge-active">Active</span>
    </div>
    <div class="toolkit-desc">Complete web penetration testing suite for reconnaissance, scanning, and fuzzing.</div>
    <div class="toolkit-tools-label">Included Tools</div>
    <div class="toolkit-tags">
      <span class="toolkit-tag">nmap</span>
      <span class="toolkit-tag">nuclei</span>
      <span class="toolkit-tag">ffuf</span>
      <span class="toolkit-tag">sqlmap</span>
      <span class="toolkit-tag">dalfox</span>
      <span class="toolkit-tag">nikto</span>
      <span class="toolkit-tag">httpx</span>
    </div>
    <div class="toolkit-code">haibox image build web-security</div>
  </article>

  <!-- VPN gateway -->
  <article class="toolkit-card" data-image="vpn-gateway">
    <div class="toolkit-card-header">
      <div class="toolkit-icon-title">
        <div class="toolkit-icon"><svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#toolkit-network"></use></svg></div>
        <h3>vpn-gateway</h3>
      </div>
      <span class="toolkit-badge badge-exp">Experimental</span>
    </div>
    <div class="toolkit-desc">Trusted tunnel gateway for OpenVPN and WireGuard profiles. Its scan gate is red and it does not route runner traffic.</div>
    <div class="toolkit-tools-label">Included Tools</div>
    <div class="toolkit-tags">
      <span class="toolkit-tag">openvpn</span>
      <span class="toolkit-tag">wireguard-tools</span>
      <span class="toolkit-tag">iproute2</span>
      <span class="toolkit-tag">wget</span>
    </div>
    <div class="toolkit-code">haibox image build vpn-gateway</div>
  </article>

  <!-- GUI -->
  <article class="toolkit-card" data-image="gui">
    <div class="toolkit-card-header">
      <div class="toolkit-icon-title">
        <div class="toolkit-icon"><svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#toolkit-gui"></use></svg></div>
        <h3>gui</h3>
      </div>
      <span class="toolkit-badge badge-exp">Experimental</span>
    </div>
    <div class="toolkit-desc">Optional Xpra seamless server for a GUI session inside an engagement runner. The session commands are not enabled yet.</div>
    <div class="toolkit-tools-label">Included Tools</div>
    <div class="toolkit-tags">
      <span class="toolkit-tag">xpra</span>
      <span class="toolkit-tag">xterm</span>
      <span class="toolkit-tag">xorg-x11-server-Xvfb</span>
      <span class="toolkit-tag">socat</span>
    </div>
    <div class="toolkit-code">haibox image build gui</div>
  </article>

  <!-- Network Security -->
  <article class="toolkit-card" data-image="network-security">
    <div class="toolkit-card-header">
      <div class="toolkit-icon-title">
        <div class="toolkit-icon"><svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#toolkit-network"></use></svg></div>
        <h3>network-security</h3>
      </div>
      <span class="toolkit-badge badge-active">Active</span>
    </div>
    <div class="toolkit-desc">Layer 3/4 packet inspection, network discovery, service fingerprinting, and DNS analysis.</div>
    <div class="toolkit-tools-label">Included Tools</div>
    <div class="toolkit-tags">
      <span class="toolkit-tag">tcpdump</span>
      <span class="toolkit-tag">socat</span>
      <span class="toolkit-tag">nmap</span>
      <span class="toolkit-tag">masscan</span>
      <span class="toolkit-tag">drill</span>
    </div>
    <div class="toolkit-code">haibox image build network-security</div>
  </article>

  <!-- AD Security -->
  <article class="toolkit-card" data-image="ad-security">
    <div class="toolkit-card-header">
      <div class="toolkit-icon-title">
        <div class="toolkit-icon"><svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#toolkit-ad"></use></svg></div>
        <h3>ad-security</h3>
      </div>
      <span class="toolkit-badge badge-exp">Experimental</span>
    </div>
    <div class="toolkit-desc">Authorized Active Directory assessment, Kerberos authentication triage, and attack-path enumeration.</div>
    <div class="toolkit-tools-label">Included Tools</div>
    <div class="toolkit-tags">
      <span class="toolkit-tag">smbclient.py</span>
      <span class="toolkit-tag">impacket</span>
      <span class="toolkit-tag">ldapsearch</span>
      <span class="toolkit-tag">kinit</span>
      <span class="toolkit-tag">nmap</span>
    </div>
    <div class="toolkit-code">haibox image build ad-security</div>
  </article>

  <!-- OSINT -->
  <article class="toolkit-card" data-image="osint">
    <div class="toolkit-card-header">
      <div class="toolkit-icon-title">
        <div class="toolkit-icon"><svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#toolkit-osint"></use></svg></div>
        <h3>osint</h3>
      </div>
      <span class="toolkit-badge badge-exp">Experimental</span>
    </div>
    <div class="toolkit-desc">Public intelligence gathering, domain reconnaissance, metadata harvesting, and email enumeration.</div>
    <div class="toolkit-tools-label">Included Tools</div>
    <div class="toolkit-tags">
      <span class="toolkit-tag">dnsrecon</span>
      <span class="toolkit-tag">exiftool</span>
      <span class="toolkit-tag">whois</span>
      <span class="toolkit-tag">subfinder</span>
      <span class="toolkit-tag">httpx</span>
    </div>
    <div class="toolkit-code">haibox image build osint</div>
  </article>

  <!-- Full -->
  <article class="toolkit-card" data-image="full">
    <div class="toolkit-card-header">
      <div class="toolkit-icon-title">
        <div class="toolkit-icon"><svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#toolkit-full"></use></svg></div>
        <h3>full</h3>
      </div>
      <span class="toolkit-badge badge-exp">Experimental</span>
    </div>
    <div class="toolkit-desc">Comprehensive toolkit bundling Web, Network, Active Directory, and OSINT capabilities into one image.</div>
    <div class="toolkit-tools-label">Included Tools</div>
    <div class="toolkit-tags">
      <span class="toolkit-tag">nuclei</span>
      <span class="toolkit-tag">impacket</span>
      <span class="toolkit-tag">socat</span>
      <span class="toolkit-tag">dnsrecon</span>
      <span class="toolkit-tag">exiftool</span>
      <span class="toolkit-tag">ffuf</span>
    </div>
    <div class="toolkit-code">haibox image build full</div>
  </article>

</div>

---

<div class="section-header" id="quickstart">
  <div class="section-tag">Quick Start</div>
  <h2 class="section-title">Up and Running in 3 Steps</h2>
  <p class="section-desc">Install HAIBOX, configure Docker, then start an offline demo.</p>
</div>

<div class="quickstart-grid">

  <div class="feature-card quickstart-card" markdown="1">
    <div class="feature-icon-wrapper">
      <svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#quick-start-install"></use></svg>
    </div>
    <h3>1. Install HAIBOX</h3>
    <p>The installer checks the release checksum and installs the CLI with <code>uv tool install</code>.</p>

```bash
curl -fsSL \
  https://0xssfl.github.io/haibox/install.sh \
  | bash
```

    <p class="hb-quickstart-link"><a href="user-guide/">Review installation requirements</a></p>
  </div>

  <div class="feature-card quickstart-card" markdown="1">
    <div class="feature-icon-wrapper">
      <svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#quick-start-docker"></use></svg>
    </div>
    <h3>2. Configure Docker</h3>
    <p>Create the client-side context, initialize HAIBOX, and check host prerequisites:</p>

```bash
docker context create haibox \
  --docker "host=unix:///var/run/docker.sock"
haibox init
haibox doctor
```

    <p class="hb-quickstart-link"><a href="user-guide/">Read the Docker setup notes</a></p>
  </div>

  <div class="feature-card quickstart-card" markdown="1">
    <div class="feature-icon-wrapper">
      <svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#quick-start-engagement"></use></svg>
    </div>
    <h3>3. Launch an Offline Demo</h3>
    <p>Build a toolkit, create an empty-scope demo, and open its shell:</p>

```bash
haibox image build web-security
haibox engagement init demo \
  --name "Offline demo" \
  --profile web-security \
  --allow-empty-scope
haibox run -- nmap --version
haibox shell
```

    <p class="hb-quickstart-link"><a href="user-guide/">Read the engagement and scope guide</a></p>
  </div>

</div>

<div class="security-banner" role="note" aria-labelledby="security-notice-title">
  <div class="security-banner-icon">
    <svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#warning"></use></svg>
  </div>
  <div class="security-banner-content">
    <h4 id="security-notice-title">Alpha software: current limits</h4>
    <ul class="security-banner-list">
      <li><strong>Image risk:</strong> dependency scans retain unresolved HIGH findings.</li>
      <li><strong>Default network:</strong> runners have no external connectivity.</li>
      <li><strong>Scoped profile:</strong> experimental forward-path prototype; host services and Docker's embedded DNS are not covered, and negative integration tests are incomplete.</li>
      <li><strong>VPN:</strong> runner routing and the kill switch are not implemented.</li>
      <li><strong>AI:</strong> AI features are not implemented.</li>
      <li><strong>Graphical workstation:</strong> graphical workstation features are not implemented.</li>
    </ul>
    <p>Use HAIBOX only on systems you own or have explicit, written authorization to assess. Review the <a href="threat-model/">Threat Model</a> and <a href="https://github.com/0xSSfL/haibox/blob/main/SECURITY.md" target="_blank" rel="noopener noreferrer">Security Policy</a>.</p>
  </div>
</div>

<p class="hb-documentation-cta"><svg class="hb-icon" width="1em" height="1em" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="assets/icons.svg#documentation"></use></svg> <a href="user-guide/">Continue to the HAIBOX User Guide <span aria-hidden="true">&#8594;</span></a></p>
