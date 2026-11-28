/* Local Privacy Operations Center: no network, storage or external assets. */
(function () {
    "use strict";
    const PAGE = 25;
    const RANK = {critical:0, high:1, medium:2, unknown:3};
    const label = value => String(value).replace(/_/g, " ");
    function filterRows(rows, filters) {
        const f = filters || {}, q = (f.search || "").trim().toLowerCase();
        const result = rows.filter(e => {
            const haystack = [e.id, e.name, ...e.website_hosts, ...e.aliases.flatMap(a => [a.id,a.name])].join(" ").toLowerCase();
            return (!q || haystack.includes(q)) &&
                (!f.priority || e.priority === f.priority) && (!f.category || e.category === f.category) &&
                (!f.exposure || (f.exposure === "unknown" ? !e.exposures.length : e.exposures.some(c => c.status === f.exposure))) &&
                (!f.request || (f.request === "none" ? !e.requests.length : e.requests.some(c => c.status === f.request))) &&
                (!f.deadline || e.requests.some(c => c.deadline === f.deadline)) &&
                (!f.queue || (f.queue === "leads" && e.discovery_lead) ||
                 (f.queue === "cases" && e.exposures.length) ||
                 (f.queue === "reviewed" && e.review_origin !== "none") ||
                 (f.queue === "skipped" && e.skipped));
        });
        const earliest = e => e.requests.reduce((n,c) => c.due_at > 0 ? Math.min(n,c.due_at) : n, Infinity);
        return result.sort((a,b) => (f.sort === "deadline" ? earliest(a) - earliest(b) :
                f.sort === "name" ? 0 : (RANK[a.priority] ?? 3) - (RANK[b.priority] ?? 3)) ||
                a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
    }
    function progress(counts) {
        const eligible = Object.entries(counts).reduce((n,[k,v]) => n + (k === "dismissed" ? 0 : v),0);
        const verified = counts.verified_removed || 0;
        return {eligible, verified, percent: eligible ? Math.round(100 * verified / eligible) : null};
    }
    function deadlineQueue(rows) {
        const order = {overdue:0,due_soon:1,scheduled:2,needs_review:3,unknown:4,not_sent:5};
        return rows.flatMap(e => e.requests.filter(c => c.deadline !== "closed").map(c => ({...c, name:e.name, id:e.id})))
            .sort((a,b) => (order[a.deadline] ?? 6) - (order[b.deadline] ?? 6) ||
                  (a.due_at || Infinity) - (b.due_at || Infinity) || a.ref.localeCompare(b.ref));
    }
    if (typeof module !== "undefined" && module.exports) module.exports = {filterRows, progress, deadlineQueue};
    if (typeof document === "undefined") return;
    const byId = id => document.getElementById(id), payload = byId("ops-payload");
    if (!payload) return;
    const data = JSON.parse(payload.textContent), rows = data.entities;
    const controls = ["search","priority","category","exposure","request","deadline","queue","sort"];
    let page = 0, selected = null;
    function el(tag, text) {
        const node = document.createElement(tag);
        if (text !== undefined) node.textContent = String(text);
        return node;
    }
    function button(text, action) {
        const b = el("button",text); b.type = "button"; b.addEventListener("click",action); return b;
    }
    function addOption(select, value) {
        const option = el("option",label(value)); option.value = value; select.append(option);
    }
    function unique(values) { return [...new Set(values)].sort(); }
    function date(ts) { return ts ? new Date(ts * 1000).toISOString().slice(0,10) : "—"; }
    function statusList(values) { return values.length ? unique(values).map(label).join(", ") : "—"; }
    function line(parent, key, value) { parent.append(el("dt",key),el("dd",value || "—")); }
    function bars(target, counts, keys) {
        const root = byId(target); root.replaceChildren();
        const total = Object.values(counts).reduce((a,b)=>a+b,0);
        for (const key of keys) {
            const value = counts[key] || 0, row = el("div"); row.className="ops-bar-row";
            const meter=el("meter"); meter.min=0; meter.max=Math.max(1,total); meter.value=value;
            meter.setAttribute("aria-label",label(key)+": "+value+" of "+total);
            row.append(el("span",label(key)),meter,el("strong",value)); root.append(row);
        }
    }
    function kpi(text, value) {
        const card=el("div"); card.className="ops-kpi"; card.append(el("strong",value),el("span",text));
        byId("ops-kpis").append(card);
    }
    const ex=data.exposure_counts, rq=data.request_counts, dl=data.deadline_counts;
    byId("ops-generated").textContent="Snapshot generated "+data.generated_at+" · analytics use the entire local snapshot, not the current filters.";
    kpi("Open exposure cases",["suspected","confirmed","removal_requested","reappeared"].reduce((n,k)=>n+(ex[k]||0),0));
    kpi("Broker-reported removed",ex.reported_removed||0);
    kpi("Verified listing removed",ex.verified_removed||0);
    kpi("Reappeared",ex.reappeared||0);
    kpi("Overdue tracker requests",dl.overdue||0);
    kpi("Due within 7 days",dl.due_soon||0);
    bars("ops-exposure-bars",ex,["suspected","confirmed","removal_requested","reported_removed","verified_removed","reappeared","dismissed"]);
    bars("ops-risk-bars",data.risk_counts,["critical","high","medium","unknown"]);
    bars("ops-request-bars",rq,unique([...Object.keys(rq),"done","no_record"]));
    const p=progress(ex), progressBar=byId("ops-progress-bar");
    byId("ops-progress-text").textContent=p.percent===null ? "No non-dismissed cases yet; progress not available." :
        p.verified+" of "+p.eligible+" non-dismissed exposure records verified removed ("+p.percent+"%).";
    if (p.percent===null) {progressBar.removeAttribute("aria-valuenow"); progressBar.setAttribute("aria-valuetext","No cases");}
    else {
        progressBar.setAttribute("aria-valuenow",p.percent);
        const meter=el("meter"); meter.min=0; meter.max=100; meter.value=p.percent; meter.setAttribute("aria-label","Verified listing removal percent"); progressBar.append(meter);
    }
    for (const cat of unique(rows.map(e=>e.category))) addOption(byId("ops-category"),cat);
    for (const state of unique(rows.flatMap(e=>e.requests.map(c=>c.status)))) if(state!=="none") addOption(byId("ops-request"),state);
    function inspect(e) {
        selected=e;
        byId("ops-selected").textContent=e.name;
        const root=byId("ops-detail"); root.replaceChildren();
        const meta=el("dl");
        for(const [k,v] of [["Broker ID",e.id],["Category",e.category],["Priority / confidence",e.priority+" / "+e.confidence],
            ["Source",e.source],["Basis",e.basis],["Review freshness",e.freshness],["Website hosts",e.website_hosts.join(", ")],
            ["Alias IDs",e.aliases.map(a=>a.id).join(", ")],["Privacy channel (manual use only)",e.channel.url],
            ["Channel scope",e.channel.scope],["Channel note",e.channel.note]]) line(meta,k,v);
        root.append(meta);
        if(e.skipped) root.append(el("p","Skipped broker group; no contact recommended."));
        if(e.missing_registry) root.append(el("p","Directory entry missing; review historical records."));
        root.append(el("h4","Exposure evidence"));
        const exposure=el("ul");
        for(const c of e.exposures) exposure.append(el("li",[c.broker_id,label(c.status),label(c.evidence_type),c.evidence_host,c.recorded_at].join(" · ")));
        if(!e.exposures.length) exposure.append(el("li","No recorded exposure; this does not establish absence."));
        root.append(exposure,el("h4","Request history"));
        const requests=el("ul");
        for(const c of e.requests) requests.append(el("li",[c.ref,label(c.status),label(c.deadline),date(c.due_at)].join(" · ")));
        if(!e.requests.length) requests.append(el("li","No recorded requests."));
        root.append(requests,el("h4","Suggested next step"));
        root.append(el("p",e.skipped?"Review the skip setting in the original CLI if you intend to change it.":
            e.exposures.some(c=>c.status==="suspected")?"Review the original evidence privately; confirm only your own listing.":
            e.exposures.some(c=>c.status==="reported_removed")?"Manually recheck the previously confirmed listing; a broker claim is not verification.":
            e.requests.some(c=>c.deadline==="overdue")?"Review the existing request and actual correspondence before using the original CLI chase command.":
            e.discovery_lead?"Use offline discovery to examine your own copied evidence.":"Review source evidence and existing records before taking action."));
        root.append(el("p","CLI handoff (no commands run by this dashboard):"),el("code","python privacy_defense.py discover scan --help"));
        byId("ops-graph").hidden=e.missing_registry;
    }
    function filters(){return Object.fromEntries(controls.map(k=>[k,byId("ops-"+k).value]));}
    function renderRows(){
        const found=filterRows(rows,filters()), pages=Math.max(1,Math.ceil(found.length/PAGE));
        page=Math.max(0,Math.min(page,pages-1));
        const body=byId("ops-results"); body.replaceChildren();
        if(selected && !found.some(e=>e.id===selected.id)){
            selected=null; byId("ops-selected").textContent="Select a broker";byId("ops-detail").replaceChildren();byId("ops-graph").hidden=true;
        }
        for(const e of found.slice(page*PAGE,(page+1)*PAGE)){
            const tr=el("tr"), name=el("td"); name.append(button(e.name,()=>inspect(e)));tr.append(name);
            const priority=el("td",e.priority);priority.className="ops-priority-"+e.priority;tr.append(priority);
            for(const v of [statusList(e.exposures.map(c=>c.status)),e.requests.length,statusList(e.requests.map(c=>c.deadline))])tr.append(el("td",v));
            body.append(tr);
        }
        if(!found.length){const tr=el("tr"),td=el("td","No broker groups match the filters.");td.colSpan=5;tr.append(td);body.append(tr);}
        byId("ops-result-count").textContent=found.length+" of "+rows.length+" broker groups";
        byId("ops-page").textContent="Page "+(page+1)+" / "+pages;
        byId("ops-prev").disabled=page===0;byId("ops-next").disabled=page===pages-1;
    }
    function resetFilters(){for(const key of controls)byId("ops-"+key).value=key==="sort"?"risk":"";page=0;}
    for(const key of controls)byId("ops-"+key).addEventListener(key==="search"?"input":"change",()=>{page=0;renderRows();});
    byId("ops-reset").addEventListener("click",()=>{resetFilters();renderRows();});
    byId("ops-prev").addEventListener("click",()=>{page--;renderRows();});
    byId("ops-next").addEventListener("click",()=>{page++;renderRows();});
    byId("ops-refresh").addEventListener("click",()=>window.location.reload());
    byId("ops-graph").addEventListener("click",()=>{
        if(!selected)return;
        document.dispatchEvent(new CustomEvent("fdb:explore-broker",{detail:{id:"broker:"+selected.id}}));
        byId("graph").scrollIntoView();
    });
    const queue=deadlineQueue(rows);
    byId("ops-deadline-summary").textContent=(dl.overdue||0)+" overdue · "+(dl.due_soon||0)+" due within 7 days · "+(dl.needs_review||0)+" need review";
    const deadlineBody=byId("ops-deadlines");
    for(const c of queue.slice(0,100)){
        const tr=el("tr"),name=el("td");name.append(button(c.name,()=>{
            resetFilters();byId("ops-search").value=c.id;renderRows();const e=rows.find(r=>r.id===c.id);if(e)inspect(e);
            byId("operations").scrollIntoView();
        }));tr.append(name);
        for(const v of [c.ref,label(c.status),date(c.due_at),label(c.deadline)])tr.append(el("td",v));
        deadlineBody.append(tr);
    }
    byId("ops-deadline-limit").textContent=queue.length>100?"First 100 of "+queue.length+" open request records; filter the workspace to review more.":queue.length+" open request records.";
    renderRows();
}());
