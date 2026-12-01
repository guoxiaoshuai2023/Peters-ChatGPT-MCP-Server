"""Zero-dependency, offline static HTML dashboard and Codex acceptance-targets generator.

Security & trust properties:
- Pure offline self-contained HTML (zero external scripts, fonts, CDNs, or network calls).
- Strictly read-only presentation layer with zero write APIs, ports, or background daemons.
- All JSON embedded safely (`</` escaped) and rendered via safe textContent / escaping.
- Live browser JS (`computeEffectiveModel`) evaluates `Date.now()` against BOTH `rendered_at_utc`
  and every host's `captured_at_utc` on initial load, tab focus/visibilitychange, and a 30s tick,
  consistently downgrading matrix cells, counts, capabilities, negative security checks, evidence
  drawer status, attention filters, and pending queue to `stale` whenever expired — eliminating
  any contradiction between top banners and green cells.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .common import atomic_write_bytes, atomic_write_json

_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Peters ChatGPT MCP Server — 双机权限与验收看板</title>
<style>
  :root {
    --bg: #f6f8fa;
    --card: #ffffff;
    --border: #d0d7de;
    --text: #1f2328;
    --muted: #656d76;
    --accent: #0969da;
    --green-bg: #dafbe1; --green-fg: #116329; --green-bd: #4ac26b;
    --blue-bg: #ddf4ff; --blue-fg: #0550ae; --blue-bd: #54aeff;
    --amber-bg: #fff8c5; --amber-fg: #9a6700; --amber-bd: #d4a72c;
    --orange-bg: #fff1e5; --orange-fg: #bc4c00; --orange-bd: #fb8f44;
    --red-bg: #ffebe9; --red-fg: #cf222e; --red-bd: #ff8182;
    --purple-bg: #fbefff; --purple-fg: #8250df; --purple-bd: #c297ff;
    --gray-bg: #f3f4f6; --gray-fg: #57606a; --gray-bd: #d0d7de;
    --dark-bg: #eaeef2; --dark-fg: #6e7781; --dark-bd: #afb8c1;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 20px 24px 60px;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, "PingFang SC", "Hiragino Sans GB", sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.5; font-size: 14px;
  }
  .wrap { max-width: 1360px; margin: 0 auto; }
  header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
    gap: 12px; margin-bottom: 16px;
  }
  h1 { margin: 0; font-size: 22px; font-weight: 700; }
  h2 { margin: 22px 0 10px; font-size: 17px; font-weight: 700; }
  h3 { margin: 14px 0 8px; font-size: 15px; font-weight: 600; }
  .subtitle { color: var(--muted); font-size: 13px; margin-top: 4px; }
  .meta-box {
    background: var(--card); border: 1px solid var(--border); border-radius: 8px;
    padding: 8px 12px; font-size: 12px; color: var(--muted);
  }
  .meta-box strong { color: var(--text); }
  .banner {
    border-radius: 8px; padding: 12px 14px; margin-bottom: 14px; border: 1px solid;
    font-size: 13px;
  }
  .banner-warn { background: var(--amber-bg); color: var(--amber-fg); border-color: var(--amber-bd); }
  .banner-err { background: var(--red-bg); color: var(--red-fg); border-color: var(--red-bd); }
  .banner-ok { background: var(--green-bg); color: var(--green-fg); border-color: var(--green-bd); }
  .grid-hosts { display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px; box-shadow: 0 1px 2px rgba(31,35,40,0.04);
  }
  .card-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px; }
  .card-title { font-size: 16px; font-weight: 700; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; }
  .kv { display: grid; grid-template-columns: 120px 1fr; gap: 4px 10px; font-size: 13px; margin-top: 6px; }
  .kv .k { color: var(--muted); }
  .pill {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 2px 8px; border-radius: 999px; border: 1px solid;
    font-size: 12px; font-weight: 600; white-space: nowrap;
  }
  .pill-btn { cursor: pointer; background: inherit; }
  .pill-btn:hover { filter: brightness(0.95); }
  .st-passed_real { background: var(--green-bg); color: var(--green-fg); border-color: var(--green-bd); }
  .st-passed_controlled { background: var(--blue-bg); color: var(--blue-fg); border-color: var(--blue-bd); }
  .st-verified_no_sample { background: var(--gray-bg); color: var(--gray-fg); border-color: var(--gray-bd); }
  .st-coverage_unconfirmed { background: var(--purple-bg); color: var(--purple-fg); border-color: var(--purple-bd); }
  .st-stale { background: var(--amber-bg); color: var(--amber-fg); border-color: var(--amber-bd); }
  .st-unverified { background: var(--orange-bg); color: var(--orange-fg); border-color: var(--orange-bd); }
  .st-failed { background: var(--red-bg); color: var(--red-fg); border-color: var(--red-bd); }
  .st-not_authorized { background: var(--dark-bg); color: var(--dark-fg); border-color: var(--dark-bd); font-weight: 500; }
  .controls {
    display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
    margin: 14px 0 12px; padding: 10px 12px;
    background: var(--card); border: 1px solid var(--border); border-radius: 8px;
  }
  .btn {
    border: 1px solid var(--border); background: #fff; color: var(--text);
    padding: 5px 10px; border-radius: 6px; cursor: pointer; font-size: 13px;
  }
  .btn.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  input[type="search"] {
    padding: 5px 10px; border: 1px solid var(--border); border-radius: 6px;
    font-size: 13px; min-width: 210px;
  }
  .legend { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; font-size: 12px; align-items: center; }
  table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; margin-bottom: 16px; }
  th, td { padding: 8px 10px; border-bottom: 1px solid #eaeef2; text-align: left; vertical-align: top; font-size: 13px; }
  th { background: #f6f8fa; font-weight: 600; color: var(--muted); font-size: 12px; }
  tr:last-child td { border-bottom: none; }
  .sec-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 8px; margin-bottom: 14px; }
  .sec-item {
    border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px;
    background: var(--card); display: flex; justify-content: space-between; align-items: center; gap: 8px;
  }
  .tag { display: inline-block; background: #eef1f4; color: #24292f; border-radius: 4px; padding: 1px 6px; font-size: 11px; margin: 1px 3px 1px 0; }
  .tag-warn { background: var(--amber-bg); color: var(--amber-fg); }
  .drawer {
    position: fixed; right: 0; top: 0; bottom: 0; width: min(520px, 95vw);
    background: var(--card); border-left: 1px solid var(--border);
    box-shadow: -6px 0 24px rgba(31,35,40,0.16); padding: 18px 20px;
    overflow-y: auto; z-index: 50; display: none;
  }
  .drawer.open { display: block; }
  .drawer-close { float: right; border: 1px solid var(--border); background: #fff; border-radius: 6px; padding: 4px 10px; cursor: pointer; }
  .muted { color: var(--muted); }
  .small { font-size: 12px; }
  .count-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Peters ChatGPT MCP Server — 双机权限与真实验收看板</h1>
      <div class="subtitle">只读离线视图 · 数据完全源自各主机实时运行态快照与不可变独立验收账本（零后台服务、零公网暴露面）</div>
    </div>
    <div class="meta-box" id="render-meta"></div>
  </header>

  <div id="live-stale-banner"></div>
  <div id="global-banners"></div>

  <h2>1. 主机总览与版本一致性</h2>
  <div class="grid-hosts" id="host-cards"></div>

  <div class="controls" id="controls">
    <span class="small muted">主机筛选：</span>
    <span id="host-filter-btns"></span>
    <span class="small muted" style="margin-left:8px;">视图筛选：</span>
    <button class="btn active" data-mode="all" id="btn-all">全部</button>
    <button class="btn" data-mode="attention" id="btn-attn">仅看需关注（红/黄/橙/紫）</button>
    <input type="search" id="search-box" placeholder="搜索项目 ID / 名称 / 路径...">
  </div>

  <div class="legend" id="legend"></div>

  <div id="host-sections"></div>

  <h2>待验收队列（Codex 与 Owner 对齐基准）</h2>
  <div id="targets-section"></div>
</div>

<aside class="drawer" id="drawer" aria-label="验收与权限证据详情">
  <button class="drawer-close" id="drawer-close">关闭</button>
  <div id="drawer-body"></div>
</aside>

<script id="dashboard-data" type="application/json">__DASHBOARD_JSON__</script>
<script>
(function() {
  const RAW_MODEL = JSON.parse(document.getElementById("dashboard-data").textContent);

  const STATUS_META = {
    passed_real:          { icon: "🟢", label: "真实已通过",     desc: "真实 ChatGPT 业务验收通过，版本与权限完全一致" },
    passed_controlled:    { icon: "🔵", label: "受控已通过",     desc: "真实 ChatGPT 受控样本通过（非真实业务会话）" },
    verified_no_sample:   { icon: "⚪", label: "核实无样本",     desc: "独立原生核实确无合法真实业务会话" },
    coverage_unconfirmed: { icon: "🟣", label: "覆盖未确认",     desc: "受资源限制/未核验候选/覆盖缺口影响，尚无法确认" },
    stale:                { icon: "🟡", label: "需重验",         desc: "版本、权限、运行健康、同步或快照时效已变，旧结果已失效" },
    unverified:           { icon: "🟠", label: "已授权待验收",   desc: "现网已开放，尚未完成独立验收或原生样本确认" },
    failed:               { icon: "🔴", label: "验收失败",       desc: "当前版本/权限下存在真实失败记录（含本地有会话但 MCP 未发现）" },
    not_authorized:       { icon: "⬛", label: "未授权",         desc: "现网未开放该项目、来源或能力" }
  };

  const CAP_LABELS = {
    project_files_read:   "项目文件读取与搜索 / Worktree",
    candidate_markdown:   "候选 Markdown 文档新建",
    agent_history:        "四来源 Agent 历史读取",
    native_file_save:     "原生附件 / 生成文件保存",
    original_file_export: "单次原件导出 (12.66 MB)",
    chunked_file_export:  "分片原件导出 (raw-parts-v1)"
  };

  const SOURCE_LABELS = {
    codex: "Codex",
    antigravity: "Antigravity",
    codeg: "Codeg",
    deepseek: "DeepSeek"
  };

  const POSITIVE_STATUSES = new Set(["passed_real", "passed_controlled", "verified_no_sample"]);

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "className") node.className = v;
        else if (k === "onclick") node.addEventListener("click", v);
        else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
      }
    }
    for (const c of children) {
      if (c === null || c === undefined) continue;
      if (typeof c === "string") node.appendChild(document.createTextNode(c));
      else node.appendChild(c);
    }
    return node;
  }

  function ageText(isoStr) {
    if (!isoStr) return "未知";
    const ms = Date.now() - Date.parse(isoStr);
    if (Number.isNaN(ms)) return isoStr;
    const mins = Math.max(0, Math.floor(ms / 60000));
    if (mins < 2) return "刚刚";
    if (mins < 60) return `${mins} 分钟前`;
    const hrs = mins / 60;
    if (hrs < 48) return `${hrs.toFixed(1)} 小时前`;
    return `${(hrs / 24).toFixed(1)} 天前`;
  }

  function hoursSince(isoStr) {
    const ms = Date.now() - Date.parse(isoStr);
    return Number.isNaN(ms) ? 9999 : Math.max(0, ms / 3600000);
  }

  function isAttention(st) {
    return st === "failed" || st === "stale" || st === "unverified" || st === "coverage_unconfirmed";
  }

  function makePill(status, clickable, onClick) {
    const meta = STATUS_META[status] || { icon: "❓", label: status };
    const attrs = { className: `pill st-${status}` + (clickable ? " pill-btn" : "") };
    if (clickable && onClick) attrs.onclick = onClick;
    return el(clickable ? "button" : "span", attrs, `${meta.icon} ${meta.label}`);
  }

  // Pure live-clock projection: guarantees banner, host card, counts, matrix, drawer,
  // attention filter, and pending queue NEVER contradict each other on expired offline HTML!
  function computeEffectiveModel() {
    const m = JSON.parse(JSON.stringify(RAW_MODEL));
    const staleHours = m.snapshot_stale_hours || 24;
    const renderAgeH = hoursSince(m.rendered_at_utc);
    const pageExpired = renderAgeH > staleHours;
    m._renderAgeH = renderAgeH;
    m._pageExpired = pageExpired;

    const liveTargets = [];
    let allKnownHealthyAndStable = m.hosts.length > 0;
    const targetFp = m.current_stable ? m.current_stable.candidate_fingerprint : null;

    for (const h of m.hosts) {
      if (h.snapshot_missing) {
        h._expiredNow = true;
        allKnownHealthyAndStable = false;
        continue;
      }
      const hostAgeH = hoursSince(h.captured_at_utc);
      const expiredNow = Boolean(h.snapshot_expired || pageExpired || hostAgeH > staleHours);
      h._hostAgeH = hostAgeH;
      h._expiredNow = expiredNow;
      const staleReason = pageExpired
        ? `offline_page_expired:${renderAgeH.toFixed(1)}h`
        : `host_snapshot_stale_live:${hostAgeH.toFixed(1)}h`;

      if (expiredNow || h.sync_degraded || !h.health || !h.health.ok || !h.runtime || !h.runtime.runtime_binding_verified || h.runtime.content_fingerprint !== targetFp) {
        allKnownHealthyAndStable = false;
      }

      const counts = {
        passed_real: 0, passed_controlled: 0, verified_no_sample: 0,
        coverage_unconfirmed: 0, failed: 0, stale: 0, unverified: 0, not_authorized: 0
      };
      for (const proj of (h.projects || [])) {
        const row = (h.matrix || {})[proj.id] || {};
        for (const sid of ["codex", "antigravity", "codeg", "deepseek"]) {
          const cell = row[sid];
          if (!cell) continue;
          if (expiredNow && POSITIVE_STATUSES.has(cell.status)) {
            cell.status = "stale";
            cell.stale_reasons = [...(cell.stale_reasons || []), staleReason];
          }
          counts[cell.status] = (counts[cell.status] || 0) + 1;
          if (isAttention(cell.status)) {
            liveTargets.push({
              host_id: h.host_id,
              display_name: h.display_name,
              target_type: "repo_agent",
              project_id: proj.id,
              project_name: proj.name || proj.id,
              source_id: sid,
              current_status: cell.status,
              stale_reasons: cell.stale_reasons || [],
              expected_item_scope_digest: cell.item_scope_digest || ""
            });
          }
        }
      }
      h.counts = counts;

      for (const [cid, cap] of Object.entries(h.capabilities || {})) {
        if (expiredNow && POSITIVE_STATUSES.has(cap.acceptance_status)) {
          cap.acceptance_status = "stale";
          cap.stale_reasons = [...(cap.stale_reasons || []), staleReason];
        }
        if (cid !== "agent_history" && cap.enabled && isAttention(cap.acceptance_status)) {
          liveTargets.push({
            host_id: h.host_id,
            display_name: h.display_name,
            target_type: "capability",
            capability_id: cid,
            current_status: cap.acceptance_status,
            stale_reasons: cap.stale_reasons || [],
            expected_item_scope_digest: cap.capability_scope_digest || ""
          });
        }
      }

      for (const sec of (h.negative_security || [])) {
        if (expiredNow && POSITIVE_STATUSES.has(sec.status)) {
          sec.status = "stale";
          sec.stale_reasons = [...(sec.stale_reasons || []), staleReason];
        }
        if (isAttention(sec.status)) {
          liveTargets.push({
            host_id: h.host_id,
            display_name: h.display_name,
            target_type: "negative_security",
            check_id: sec.check_id,
            label: sec.label,
            current_status: sec.status,
            stale_reasons: sec.stale_reasons || [],
            expected_item_scope_digest: (h.policy && (h.policy.host_security_boundary_digest || h.policy.full_policy_digest)) || ""
          });
        }
      }
    }

    const prio = { failed: 0, unverified: 1, coverage_unconfirmed: 2, stale: 3 };
    liveTargets.sort((a, b) => (prio[a.current_status] ?? 9) - (prio[b.current_status] ?? 9));
    m.acceptance_targets = liveTargets;
    m.summary.pending_target_count = liveTargets.length;
    m.summary.all_hosts_match_stable = allKnownHealthyAndStable;
    return m;
  }

  let selectedHost = "ALL";
  let mode = "all";
  let search = "";
  let activeDrawerCtx = null;

  function openDrawer(title, rows, ctx) {
    activeDrawerCtx = ctx || null;
    const body = document.getElementById("drawer-body");
    body.innerHTML = "";
    body.appendChild(el("h3", null, title));
    for (const [k, v] of rows) {
      const valNode = typeof v === "string" ? el("div", { className: "mono", style: "word-break:break-all;" }, v) : v;
      body.appendChild(el("div", { style: "margin:10px 0;" },
        el("div", { className: "small muted" }, k),
        valNode
      ));
    }
    document.getElementById("drawer").classList.add("open");
  }
  document.getElementById("drawer-close").addEventListener("click", () => {
    activeDrawerCtx = null;
    document.getElementById("drawer").classList.remove("open");
  });

  function buildDrawerRows(cell, extraRows) {
    const rows = [
      ["当前判定状态", makePill(cell.status || cell.acceptance_status, false)],
      ...(extraRows || []),
    ];
    if (cell.failure_reason) rows.push(["失败分类", cell.failure_reason]);
    if (cell.stale_reasons && cell.stale_reasons.length > 0) rows.push(["失效/需重验原因", cell.stale_reasons.join("\n")]);
    if (cell.mcp_probe) rows.push(["可选 MCP 轻量探测提示（非原生核实结论）", JSON.stringify(cell.mcp_probe, null, 2)]);
    const ev = cell.latest_evidence;
    if (ev) {
      rows.push(["历史独立验收方与等级", `${ev.verified_by} (${ev.verifier_role}) · ${ev.evidence_tier}`]);
      rows.push(["历史验收结论 / 时间 (UTC)", `${ev.verdict} @ ${ev.verified_at_utc}`]);
      rows.push(["验收时运行包指纹", ev.verified_runtime_fingerprint]);
      rows.push(["验收时作用域指纹", ev.verified_item_scope_digest]);
      if (ev.tested_projects && ev.tested_projects.length > 0) rows.push(["历史实际验证项目", ev.tested_projects.join(", ")]);
      if (ev.sample_summary) rows.push(["核验样本摘要", ev.sample_summary]);
      if (ev.report_path) rows.push(["私有独立报告路径", ev.report_path]);
      if (ev.evidence_ref) rows.push(["证据索引 / 链接引用", ev.evidence_ref]);
      if (ev.notes) rows.push(["备注", ev.notes]);
    } else {
      rows.push(["独立验收记录", "尚无有效独立验收记录"]);
    }
    if (cell.historical_evidence && cell.historical_evidence.length > 0) {
      rows.push(["旧作用域/旧版本历史验收记录（不遮盖当前作用域结论）", cell.historical_evidence.map(h => `${h.verified_at_utc} [${h.verified_by}] ${h.verdict} (scope=${(h.verified_item_scope_digest || "").slice(0, 12)}, contract=${h.acceptance_contract_version || "?"}): ${h.sample_summary || h.report_path}`).join("\n")]);
    }
    if (cell.developer_notes && cell.developer_notes.length > 0) {
      rows.push(["开发方自验参考记录（不计入绿灯）", cell.developer_notes.map(n => `${n.verified_at_utc} [${n.verified_by}] ${n.verdict}: ${n.sample_summary || n.notes}`).join("\n")]);
    }
    return rows;
  }

  function renderAll() {
    const MODEL = computeEffectiveModel();
    const staleHours = MODEL.snapshot_stale_hours || 24;

    // 1. Header meta
    const metaEl = document.getElementById("render-meta");
    metaEl.innerHTML = "";
    metaEl.append(
      el("div", null, "权威推荐正式版：", el("strong", { className: "mono" }, `v${MODEL.current_stable.version}`), " ", el("span", { className: "mono" }, `(${MODEL.current_stable.candidate_fingerprint.slice(0, 12)})`)),
      el("div", null, "本页面渲染时间：", el("strong", { className: "mono" }, MODEL.rendered_at_utc), `（${ageText(MODEL.rendered_at_utc)}）`),
      el("div", null, "验收契约版本：", el("strong", { className: "mono" }, MODEL.acceptance_contract_version), " · 待验项：", el("strong", null, String(MODEL.summary.pending_target_count)))
    );

    // 2. Live stale banner
    const liveBanner = document.getElementById("live-stale-banner");
    liveBanner.innerHTML = "";
    const liveStaleHosts = MODEL.hosts.filter(h => !h.snapshot_missing && h._expiredNow);
    if (MODEL._pageExpired || liveStaleHosts.length > 0) {
      const msgs = [];
      if (MODEL._pageExpired) msgs.push(`当前打开的离线看板已渲染于 ${ageText(MODEL.rendered_at_utc)}（超过 ${staleHours} 小时阈值），所有正面结果已实时降级为“需重验”，请运行 mcp_ops.py refresh 刷新。`);
      for (const h of liveStaleHosts) {
        msgs.push(`主机 ${h.display_name} (${h.host_id}) 快照采集于 ${ageText(h.captured_at_utc)}，历史验收不可当作当前实时绿灯。`);
      }
      liveBanner.appendChild(el("div", { className: "banner banner-warn" }, el("strong", null, "时效提醒："), msgs.join(" ")));
    }

    // 3. Global banners
    const gBanners = document.getElementById("global-banners");
    gBanners.innerHTML = "";
    if (MODEL.global_warnings && MODEL.global_warnings.length > 0) {
      gBanners.appendChild(el("div", { className: "banner banner-err" },
        el("strong", null, "全局同步/状态告警："),
        MODEL.global_warnings.map(w => `[${w.code}] ${w.detail}`).join("；")
      ));
    }
    if (MODEL.hosts.length > 0) {
      if (MODEL.summary.all_hosts_match_stable) {
        gBanners.appendChild(el("div", { className: "banner banner-ok" },
          `✅ 全部 ${MODEL.hosts.length} 台已知主机均健康在线且运行权威正式版 v${MODEL.current_stable.version}（指纹 ${MODEL.current_stable.candidate_fingerprint.slice(0, 12)}）。注意：版本一致不代表各项目验收均已通过，请核对下方矩阵。`
        ));
      } else {
        gBanners.appendChild(el("div", { className: "banner banner-warn" },
          `⚠️ 当前已知主机存在版本不一致、快照缺失/过期、运行绑定未核实或健康/同步告警，暂不可视为全部稳定就绪，请查看下方各主机卡片。`
        ));
      }
    }

    // 4. Legend (once)
    const legend = document.getElementById("legend");
    if (!legend.hasChildNodes()) {
      legend.appendChild(el("span", { className: "muted" }, "状态图例："));
      for (const [k, m] of Object.entries(STATUS_META)) {
        legend.appendChild(el("span", { className: `pill st-${k}`, title: m.desc }, `${m.icon} ${m.label}`));
      }
    }

    // 5. Host cards
    const cardsEl = document.getElementById("host-cards");
    cardsEl.innerHTML = "";
    for (const h of MODEL.hosts) {
      const card = el("div", { className: "card" });
      if (h.snapshot_missing) {
        card.append(
          el("div", { className: "card-head" }, el("div", { className: "card-title" }, h.display_name), el("span", { className: "pill st-failed" }, "🔴 缺少快照 / 状态未知")),
          el("div", { className: "small muted" }, (h.sync_warnings || []).map(w => `[${w.code}] ${w.detail}`).join("；") || "仅收到探针或历史记录，尚未收到该主机 snapshot.json。")
        );
        cardsEl.appendChild(card);
        continue;
      }
      const rel = h.release_check || {};
      const badge = (!h.health.ok || h.sync_degraded || !h.runtime.runtime_binding_verified)
        ? el("span", { className: "pill st-failed" }, "🔴 健康/绑定/同步异常")
        : (h._expiredNow ? el("span", { className: "pill st-stale" }, "🟡 快照已过期") : el("span", { className: "pill st-passed_real" }, "🟢 运行态健康"));

      card.appendChild(el("div", { className: "card-head" },
        el("div", null, el("div", { className: "card-title" }, `${h.display_name} (${h.host_id})`), el("div", { className: "small muted" }, h.chatgpt_plugin_name ? `ChatGPT 插件：${h.chatgpt_plugin_name}` : "")),
        badge
      ));
      const bchk = h.boundary_check || {};
      const toolInfo = h.ops_tool || {};
      const toolText = toolInfo.ops_files_sha256
        ? `ops=${toolInfo.ops_files_sha256.slice(0, 12)}` + (toolInfo.git_commit ? ` · git=${toolInfo.git_commit.slice(0, 12)}` + (toolInfo.git_dirty ? " (dirty)" : "") : "")
        : "未记录";
      const kv = el("div", { className: "kv" },
        el("div", { className: "k" }, "运行版本"), el("div", { className: "mono" }, `v${rel.live_version || "?"} · ${(h.runtime.content_fingerprint || "missing").slice(0, 12)} · 活进程绑定=${String(h.runtime.runtime_binding_verified)} ${rel.up_to_date ? "✅" : "⚠️ " + (rel.action_required || "")}`),
        el("div", { className: "k" }, "权限模式"), el("div", { className: "mono" }, `${h.policy.mode || "?"} · 安全边界 ${(h.policy.host_security_boundary_digest || h.policy.full_policy_digest || "none").slice(0, 12)} · lint=${(h.policy.lint_findings || []).length}`),
        el("div", { className: "k" }, "活进程 / 端口"), el("div", { className: "mono" }, `PID=${h.runtime.pid ?? "N/A"} · HTTP=${h.runtime.http_status ?? "N/A"} · CWD核实=${String(h.runtime.live_cwd_matches_runtime_dir)} · 隧道PID=${h.runtime.tunnel_pid ?? "N/A"}`),
        el("div", { className: "k" }, "输出隔离校验"), el("div", { className: "mono" }, `已核查 ${bchk.checked_project_roots_count ?? "?"} 项目 / ${bchk.checked_worktree_roots_count ?? "?"} 工作树 · state隔离=${String(bchk.state_dir_outside_all_worktrees)} · output保护=${String(bchk.output_dir_protected_from_mcp)}`),
        el("div", { className: "k" }, "最后成功采集"), el("div", { className: "mono" }, `${h.captured_at_utc}（${ageText(h.captured_at_utc)}，seq=#${h.snapshot_seq}）`),
        el("div", { className: "k" }, "采集工具出处"), el("div", { className: "mono" }, toolText),
        el("div", { className: "k" }, "授权规模"), el("div", null, `${(h.projects || []).length} 个登记项目 · 已启来源：${Object.entries(h.sources || {}).filter(([,s]) => s.enabled).map(([k]) => SOURCE_LABELS[k] || k).join(" / ") || "无"}`)
      );
      card.appendChild(kv);

      if (h.local_inspect_status && h.local_inspect_status.last_attempt_ok === false) {
        const ls = h.local_inspect_status;
        card.appendChild(el("div", { className: "banner banner-err", style: "margin:8px 0 0;padding:8px 10px;" },
          `最近一次本地巡检失败（${ls.last_attempt_at_utc}）：${(ls.last_error_codes || []).join("，") || ls.last_probe_error_code || "unknown"}。上方共享快照仅为此前最后一次成功采集，当前正面结论已降级。`
        ));
      }

      if (h.health.issues && h.health.issues.length > 0) {
        card.appendChild(el("div", { className: "banner banner-err", style: "margin:8px 0 0;padding:8px 10px;" }, "运行健康问题：" + h.health.issues.join("，")));
      }
      if (h.sync_warnings && h.sync_warnings.length > 0) {
        card.appendChild(el("div", { className: "banner banner-warn", style: "margin:8px 0 0;padding:8px 10px;" }, "iCloud 同步/完整度告警：" + h.sync_warnings.map(w => `[${w.code}] ${w.detail}`).join("；")));
      }

      const cntRow = el("div", { className: "count-row" });
      for (const key of ["passed_real", "passed_controlled", "verified_no_sample", "stale", "unverified", "coverage_unconfirmed", "failed"]) {
        const n = (h.counts || {})[key] || 0;
        if (n > 0) cntRow.appendChild(el("span", { className: `pill st-${key}` }, `${STATUS_META[key].icon} ${STATUS_META[key].label}: ${n}`));
      }
      card.appendChild(cntRow);
      cardsEl.appendChild(card);
    }

    // 6. Host filter buttons
    const hostFilterEl = document.getElementById("host-filter-btns");
    hostFilterEl.innerHTML = "";
    const mkHostBtn = (id, label) => el("button", {
      className: "btn" + (selectedHost === id ? " active" : ""),
      onclick: () => { selectedHost = id; renderAll(); }
    }, label);
    hostFilterEl.appendChild(mkHostBtn("ALL", "全部主机"));
    for (const h of MODEL.hosts) hostFilterEl.appendChild(mkHostBtn(h.host_id, h.display_name));
    document.getElementById("btn-all").classList.toggle("active", mode === "all");
    document.getElementById("btn-attn").classList.toggle("active", mode === "attention");

    // 7. Host detail sections
    const root = document.getElementById("host-sections");
    root.innerHTML = "";
    const visibleHosts = MODEL.hosts.filter(h => selectedHost === "ALL" || h.host_id === selectedHost);

    for (const h of visibleHosts) {
      const sec = el("section", { style: "margin-bottom:26px;" });
      sec.appendChild(el("h2", null, `主机：${h.display_name} (${h.host_id})`));
      if (h.snapshot_missing) {
        sec.appendChild(el("div", { className: "banner banner-err" }, "尚未采集到该主机有效快照，状态未知。"));
        root.appendChild(sec);
        continue;
      }

      // A. Negative Security Strip
      sec.appendChild(el("h3", null, "反向安全基线（绑定整机版本 + 完整安全边界指纹）"));
      const secStrip = el("div", { className: "sec-strip" });
      for (const item of (h.negative_security || [])) {
        secStrip.appendChild(el("div", { className: "sec-item" },
          el("div", { className: "small" }, item.label),
          makePill(item.status, true, () => openDrawer(
            `${h.display_name} · 反向安全：${item.label}`,
            buildDrawerRows(item, [
              ["检查项 ID", item.check_id],
              ["现网安全边界指纹", (h.policy.host_security_boundary_digest || h.policy.full_policy_digest) || "N/A"]
            ]),
            { kind: "sec", host_id: h.host_id, check_id: item.check_id }
          ))
        ));
      }
      sec.appendChild(secStrip);

      // B. Repo x Agent Acceptance Matrix
      if (h.host_level_unscoped_grants && h.host_level_unscoped_grants.length > 0) {
        sec.appendChild(el("div", { className: "banner banner-warn", style: "margin:10px 0;" },
          "主机级未归属项目显式会话（不摊入下方项目矩阵，仅全局检索可见）：" +
          h.host_level_unscoped_grants.map(g => `${SOURCE_LABELS[g.source_id] || g.source_id} ${g.unscoped_explicit_thread_count} 条`).join("；")
        ));
      }
      sec.appendChild(el("h3", null, "项目 × Agent 历史读取权限与真实验收矩阵（点击任意状态查看证据）"));
      const mTable = el("table");
      mTable.appendChild(el("thead", null, el("tr", null,
        el("th", null, "项目 / 授权范围"),
        el("th", null, "Codex"),
        el("th", null, "Antigravity"),
        el("th", null, "Codeg"),
        el("th", null, "DeepSeek")
      )));
      const tbody = el("tbody");
      let shownRows = 0;
      for (const proj of (h.projects || [])) {
        const rowCells = (h.matrix || {})[proj.id] || {};
        const matchSearch = !search || `${proj.id} ${proj.name} ${proj.root}`.toLowerCase().includes(search);
        const hasAttn = Object.values(rowCells).some(c => isAttention(c.status));
        if (!matchSearch) continue;
        if (mode === "attention" && !hasAttn) continue;
        shownRows++;

        const projInfo = el("td", null,
          el("div", null, el("strong", null, proj.name || proj.id), " ", el("span", { className: "mono muted" }, `(${proj.id})`)),
          el("div", { className: "mono muted small", style: "word-break:break-all;" }, proj.root),
          el("div", { className: "small", style: "margin-top:3px;" },
            el("span", { className: "tag" }, proj.auth_kind === "repository" ? "Git 仓库模式" : "外层目录模式"),
            el("span", { className: "tag" }, `Worktrees: ${proj.valid_worktree_count}/${proj.worktree_count}`),
            proj.exclude && proj.exclude.length > 0 ? el("span", { className: "tag" }, `排除规则: ${proj.exclude.length} 条`) : null,
            proj.files_all_excluded ? el("span", { className: "tag tag-warn" }, "文件子路径全排除") : null,
            proj.candidate_enabled ? el("span", { className: "tag" }, "候选可写") : el("span", { className: "tag" }, "候选未启用")
          )
        );
        const tr = el("tr", null, projInfo);
        for (const sid of ["codex", "antigravity", "codeg", "deepseek"]) {
          const cell = rowCells[sid] || { status: "not_authorized" };
          const subNote = (cell.stale_reasons && cell.stale_reasons.length > 0)
            ? cell.stale_reasons[0]
            : (cell.grant_detail ? cell.grant_detail : (cell.grant_mode === "v1_explicit_threads_only" ? `v1 逐线程(${cell.explicit_thread_count})` : null));
          tr.appendChild(el("td", null,
            makePill(cell.status, true, () => openDrawer(
              `${h.display_name} · ${proj.name} × ${SOURCE_LABELS[sid]}`,
              buildDrawerRows(cell, [
                ["项目根目录", proj.root],
                ["授权方式", `${cell.grant_mode || "disabled"}${cell.grant_detail ? " (" + cell.grant_detail + ")" : ""}`],
                ["排除规则", (proj.exclude || []).join(", ") || "无"],
                ["现网单元格作用域指纹", cell.item_scope_digest || "N/A"],
                ["现网运行包指纹", h.runtime.content_fingerprint || "N/A"]
              ]),
              { kind: "cell", host_id: h.host_id, project_id: proj.id, source_id: sid }
            )),
            subNote ? el("div", { className: "small muted", style: "margin-top:3px;" }, subNote) : null
          ));
        }
        tbody.appendChild(tr);
      }
      if (shownRows === 0) {
        tbody.appendChild(el("tr", null, el("td", { colspan: "5", className: "muted" }, "当前筛选条件下无匹配项目。")));
      }
      mTable.appendChild(tbody);
      sec.appendChild(mTable);

      // C. Host Capabilities Table
      sec.appendChild(el("h3", null, "产品能力开放状态与代表性验收范围"));
      const cTable = el("table");
      cTable.appendChild(el("thead", null, el("tr", null,
        el("th", null, "产品能力"),
        el("th", null, "现网开放状态"),
        el("th", null, "实际开放项目范围"),
        el("th", null, "代表性验收状态"),
        el("th", null, "实际已测项目（不外推未测项目）")
      )));
      const cBody = el("tbody");
      for (const [cid, label] of Object.entries(CAP_LABELS)) {
        const cap = (h.capabilities || {})[cid] || { enabled: false, mode: "disabled", authorized_project_ids: [], acceptance_status: "not_authorized" };
        if (mode === "attention" && !isAttention(cap.acceptance_status)) continue;
        const authList = cap.authorized_project_ids || [];
        const pendList = cap.pending_project_ids || [];
        const exclList = cap.excluded_all_files_project_ids || [];
        const unvExclList = cap.unverified_exclude_project_ids || [];
        const isUnverifiedStartup = !cap.enabled && isAttention(cap.acceptance_status);
        const authScope = cap.enabled
          ? `${authList.length} 个项目：${authList.join(", ")}`
            + (exclList.length > 0 ? `（全排除不适用：${exclList.join(", ")}）` : "")
            + (unvExclList.length > 0 ? `（复杂排除待核实：${unvExclList.join(", ")}）` : "")
          : (isUnverifiedStartup
            ? `生效范围未核实（待重启/核验，磁盘配置覆盖 ${pendList.length} 个项目：${pendList.join(", ") || "无"}）`
            : "未开放");
        const testedScope = (cap.tested_projects && cap.tested_projects.length > 0)
          ? cap.tested_projects.join(", ")
          : (cap.enabled ? "尚未登记代表性实测项目" : (isUnverifiedStartup ? "待重启/核实生效状态后再验收" : "—"));
        const actNote = cap.activation_model === "startup_frozen"
          ? `启动冻结 (${cap.live_activation_status || cap.mode} · 注册=${cap.tool_registration_status || "unverified"} · 运行期=${cap.runtime_request_policy || "unknown"})`
          : (cap.activation_model === "hot_reloaded" ? "热加载生效" : "");
        cBody.appendChild(el("tr", null,
          el("td", null, el("strong", null, label), el("div", { className: "small muted" }, cap.detail || "")),
          el("td", { className: "mono" },
            el("div", null, cap.enabled ? `✅ ${cap.mode}` : (isUnverifiedStartup ? `⚠️ ${cap.mode}` : `⬛ ${cap.mode}`)),
            actNote ? el("div", { className: "small muted" }, actNote) : null
          ),
          el("td", { className: "small" }, authScope),
          el("td", null, makePill(cap.acceptance_status, true, () => openDrawer(
            `${h.display_name} · 能力：${label}`,
            buildDrawerRows(cap, [
              ["现网模式 / 磁盘开关", `${cap.mode || "disabled"} (disk_enabled=${String(Boolean(cap.disk_configured_enabled))})`],
              ["生效模型 / 状态", `${cap.activation_model || "unknown"} · ${cap.live_activation_status || "unknown"}`],
              ["工具注册 / 运行期策略", `${cap.tool_registration_status || "unknown"} · ${cap.runtime_request_policy || "unknown"}`],
              ["实际已核实开放项目数", String(authList.length)],
              ["现网能力作用域指纹", cap.capability_scope_digest || "N/A"]
            ]),
            { kind: "cap", host_id: h.host_id, capability_id: cid }
          ))),
          el("td", { className: "small" }, testedScope)
        ));
      }
      cTable.appendChild(cBody);
      sec.appendChild(cTable);

      root.appendChild(sec);
    }

    // 8. Pending Acceptance Targets Table (+ Unverified Pending-Restart Capabilities)
    const tRoot = document.getElementById("targets-section");
    tRoot.innerHTML = "";
    const filteredUnverifiedCaps = (MODEL.unverified_capabilities || []).filter(u => selectedHost === "ALL" || u.host_id === selectedHost);
    if (filteredUnverifiedCaps.length > 0) {
      tRoot.appendChild(el("div", { className: "banner banner-warn" },
        el("strong", null, `⚠️ 待重启 / 启动时序未核实能力（${filteredUnverifiedCaps.length} 项，未计入下方已开放验收清单）：`),
        filteredUnverifiedCaps.map(u => `${u.display_name} · ${CAP_LABELS[u.capability_id] || u.capability_id} [${u.mode} / ${u.tool_registration_status} -> ${u.action_required}]`).join("；")
      ));
    }
    const filteredTargets = (MODEL.acceptance_targets || []).filter(t => selectedHost === "ALL" || t.host_id === selectedHost);
    if (filteredTargets.length === 0) {
      tRoot.appendChild(el("div", { className: "banner banner-ok" }, "当前筛选范围内无待验收项。"));
    } else {
      const tTable = el("table");
      tTable.appendChild(el("thead", null, el("tr", null,
        el("th", null, "主机"),
        el("th", null, "类型"),
        el("th", null, "验收对象"),
        el("th", null, "当前状态"),
        el("th", null, "原因 / 作用域指纹前 12 位")
      )));
      const tBody = el("tbody");
      for (const t of filteredTargets) {
        const objLabel = t.target_type === "repo_agent"
          ? `${t.project_name} (${t.project_id}) × ${SOURCE_LABELS[t.source_id] || t.source_id}`
          : (t.target_type === "capability" ? (CAP_LABELS[t.capability_id] || t.capability_id) : (t.label || t.check_id));
        tBody.appendChild(el("tr", null,
          el("td", null, `${t.display_name}`),
          el("td", { className: "mono small" }, t.target_type),
          el("td", null, objLabel),
          el("td", null, makePill(t.current_status, false)),
          el("td", { className: "mono small muted" }, ((t.stale_reasons || []).join("; ") || "待首次验收") + ` | scope=${(t.expected_item_scope_digest || "").slice(0, 12)}`)
        ));
      }
      tTable.appendChild(tBody);
      tRoot.appendChild(tTable);
    }

    // If evidence drawer is currently open, refresh it against live effective state!
    if (activeDrawerCtx && document.getElementById("drawer").classList.contains("open")) {
      const h = MODEL.hosts.find(x => x.host_id === activeDrawerCtx.host_id);
      if (h && !h.snapshot_missing) {
        if (activeDrawerCtx.kind === "cell") {
          const cell = ((h.matrix || {})[activeDrawerCtx.project_id] || {})[activeDrawerCtx.source_id];
          if (cell) openDrawer(`${h.display_name} · ${activeDrawerCtx.project_id} × ${SOURCE_LABELS[activeDrawerCtx.source_id]}`, buildDrawerRows(cell, []), activeDrawerCtx);
        } else if (activeDrawerCtx.kind === "cap") {
          const cap = (h.capabilities || {})[activeDrawerCtx.capability_id];
          if (cap) openDrawer(`${h.display_name} · 能力：${CAP_LABELS[activeDrawerCtx.capability_id]}`, buildDrawerRows(cap, []), activeDrawerCtx);
        } else if (activeDrawerCtx.kind === "sec") {
          const item = (h.negative_security || []).find(x => x.check_id === activeDrawerCtx.check_id);
          if (item) openDrawer(`${h.display_name} · 反向安全：${item.label}`, buildDrawerRows(item, []), activeDrawerCtx);
        }
      }
    }
  }

  document.getElementById("btn-all").addEventListener("click", () => { mode = "all"; renderAll(); });
  document.getElementById("btn-attn").addEventListener("click", () => { mode = "attention"; renderAll(); });
  document.getElementById("search-box").addEventListener("input", (e) => { search = (e.target.value || "").trim().toLowerCase(); renderAll(); });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) renderAll(); });
  window.addEventListener("focus", () => renderAll());
  setInterval(renderAll, 30000);

  renderAll();
})();
</script>
</body>
</html>
"""


def render_html(model: dict[str, Any]) -> str:
    safe_json = json.dumps(model, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return _HTML_TEMPLATE.replace("__DASHBOARD_JSON__", safe_json)


def write_dashboard_outputs(
    model: dict[str, Any],
    output_dir: Path,
) -> dict[str, str]:
    """Write local offline dashboard.html and machine-readable acceptance-targets.json (0600).

    Only sets 0o700 when creating a new output_dir; does not silently mutate permissions on
    pre-existing directories.
    """
    output_dir = output_dir.expanduser().resolve()
    if not output_dir.exists():
        output_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(output_dir, 0o700)
    html_path = output_dir / "dashboard.html"
    targets_path = output_dir / "acceptance-targets.json"
    atomic_write_bytes(html_path, render_html(model).encode("utf-8"), mode=0o600)
    targets_doc = {
        "schema_version": model["schema_version"],
        "acceptance_contract_version": model["acceptance_contract_version"],
        "rendered_at_utc": model["rendered_at_utc"],
        "current_stable": model["current_stable"],
        "summary": model["summary"],
        "global_warnings": model["global_warnings"],
        "hosts": [
            {
                "host_id": h["host_id"],
                "display_name": h.get("display_name"),
                "chatgpt_plugin_name": h.get("chatgpt_plugin_name"),
                "ops_tool": h.get("ops_tool"),
                "snapshot_missing": h.get("snapshot_missing"),
                "snapshot_seq": h.get("snapshot_seq"),
                "snapshot_self_sha256": h.get("snapshot_self_sha256"),
                "captured_at_utc": h.get("captured_at_utc"),
                "snapshot_expired": h.get("snapshot_expired"),
                "local_inspect_status": h.get("local_inspect_status"),
                "host_level_unscoped_grants": h.get("host_level_unscoped_grants") or [],
                "health_ok": (h.get("health") or {}).get("ok"),
                "sync_degraded": h.get("sync_degraded"),
                "runtime_fingerprint": (h.get("runtime") or {}).get("content_fingerprint"),
                "runtime_binding_verified": (h.get("runtime") or {}).get("runtime_binding_verified"),
                "policy_mode": (h.get("policy") or {}).get("mode"),
                "policy_digest": (h.get("policy") or {}).get("full_policy_digest"),
                "security_boundary_digest": (h.get("policy") or {}).get("host_security_boundary_digest"),
                "counts": h.get("counts"),
            }
            for h in model["hosts"]
        ],
        "acceptance_targets": model["acceptance_targets"],
        "unverified_capabilities": model.get("unverified_capabilities") or [],
    }
    atomic_write_json(targets_path, targets_doc, mode=0o600)
    return {
        "dashboard_html": str(html_path),
        "acceptance_targets_json": str(targets_path),
    }
