(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c =>
    ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'})[c]);
  const icon = name => '<svg class="ico" aria-hidden="true"><use href="#i-' + name + '"/></svg>';
  const names = {malicious:'Malicious', suspicious:'Suspicious', low_risk:'Low risk', inconclusive:'Inconclusive', unknown:'Unknown'};
  const types = {url:'URL', ip:'IP address', domain:'Domain', hash:'File hash', asn:'ASN'};
  const pages = {
    overview:['Overview','Threat overview','Monitor indicator activity and review potential threats.'],
    list:['Analyses','All analyses','Inspect recent observations and the evidence behind each verdict.'],
    review:['Review queue','Review queue','Results marked for manual review, including incomplete checks.'],
    sources:['Providers','Intelligence providers','Configuration and observed outcomes in the selected period. No live probes.']
  };
  const fmt = n => n.toLocaleString('en-US');
  const pct = n => n == null ? '—' : n + '%';
  const day = 86400000;
  const dateLabel = n => new Date(n).toLocaleDateString('en-US',{month:'short',day:'numeric',timeZone:'UTC'});
  const badge = verdict => '<span class="pill ' + (Object.hasOwn(names, verdict) ? verdict : 'unknown') + '">' + esc(names[verdict] || 'Unknown') + '</span>';
  const pretty = s => String(s || '').replaceAll('_',' ').replace(/^./,x => x.toUpperCase());
  const label = r => (r.indicator_type === 'asn' ? 'AS' : '') + (r.target || 'Invalid input');
  let data = {rows:[], providers:{}}, rangeRows = [], filtered = [], page = 0, section = 'overview', sort = 'time', direction = -1;
  let bins = [], loading = false;
  const role = document.body.dataset.role;
  if (role==='viewer') { $('open').hidden=true; $('export').hidden=true; }
  const remote = document.body.dataset.query;
  let revision = 0, timer;
  async function post(url, payload) {
    const response = await fetch(url, {method:'POST',cache:'no-store',
      headers:{'Content-Type':'application/json','X-CSRF-Token':document.querySelector('meta[name="csrf-token"]')?.content || ''},
      body:JSON.stringify(payload)});
    if (!response.ok) throw new Error('Request unavailable. Check your access and input.');
    return response.json();
  }
  const query = () => ({days:Number($('range').value), page, sort, direction, limit:section==='overview'?6:15,
    ti_search:$('search').value.trim(), verdict:$('verdict').value, review:section==='review',providers:section==='sources'});
  const amount = (rows, test=()=>true) => rows.reduce((n,r)=>n+(test(r)?(r.count || 1):0),0);
  const flagged = r => ['malicious','suspicious'].includes(r.verdict);
  for (const [value,name] of Object.entries(names)) $('verdict').add(new Option(name,value));

  function line(values, left, top, width, height, max) {
    const x = i => left + i * width / (values.length-1);
    const y = n => top + height - n * height / max;
    return values.map((n,i) => {
      if (!i) return 'M'+left+','+y(n);
      const mid = (x(i-1) + x(i)) / 2;
      return 'C'+mid+','+y(values[i-1])+' '+mid+','+y(n)+' '+x(i)+','+y(n);
    }).join(' ');
  }

  function curve(values, id, color, x, y, w, h, max, stroke) {
    const path = line(values,x,y,w,h,max);
    return `<defs><linearGradient id="${id}" x1="0" x2="0" y1="0" y2="1">
      <stop offset="0%" stop-color="${color}" stop-opacity=".21"/>
      <stop offset="100%" stop-color="${color}" stop-opacity=".01"/>
      </linearGradient></defs>
      <path d="${path} L${x+w},${y+h} H${x} Z" fill="url(#${id})"/>
      <path d="${path}" stroke="${color}" stroke-width="${stroke}" fill="none" stroke-linecap="round" vector-effect="non-scaling-stroke"/>`;
  }

  function stats() {
    const fields = [
      ['Total analyses','activity','blue', () => true],
      ['Malicious','shield','red', r => r.verdict === 'malicious'],
      ['Suspicious','review','amber', r => r.verdict === 'suspicious'],
      ['Low risk','safe','teal', r => r.verdict === 'low_risk']
    ];
    $('stats').innerHTML = fields.map(([title,symbol,color,test],i) => {
      const values = bins.map(bin => amount(bin.rows,test));
      const spark = curve(values,'s'+i,'var(--'+color+')',1,3,98,30,Math.max(...values,1),1.8);
      return `<article class="stat"><div class="row"><span class="tile ${color}">${icon(symbol)}</span>${title}</div>
      <div class="row"><strong>${fmt(amount(rangeRows,test))}</strong><svg class="spark" aria-hidden="true" viewBox="0 0 100 36" preserveAspectRatio="none">${spark}</svg></div></article>`;
    }).join('');
    const total = amount(rangeRows);
    let offset = 0, arcs = '', labels = '';
    for (const [key,name] of Object.entries(names)) {
      const count = amount(rangeRows,r => r.verdict === key);
      const size = total ? count * 100 / total : 0;
      if (size) {
        const length = size === 100 ? size : size - Math.min(0.65,size/4);
        arcs += `<circle class="${key}" cx="60" cy="60" r="50" fill="none" stroke="var(--c)" stroke-width="13"
          pathLength="100" stroke-dasharray="${length} ${100-length}" stroke-dashoffset="${-offset}"><title>${name} · ${size.toFixed(1)}%</title></circle>`;
      }
      offset += size;
      labels += `<div class="slice ${key}">${name}<strong>${fmt(count)}</strong></div>`;
    }
    $('breakdown').innerHTML = `<div class="ring"><svg viewBox="0 0 120 120" aria-hidden="true">
      <circle cx="60" cy="60" r="50" fill="none" stroke="var(--soft)" stroke-width="13"/>${arcs}</svg>
      <div><strong>${fmt(total)}</strong>Total</div></div><div class="slices">${labels}</div>`;
    chart();
  }

  function chart() {
    const el = $('activity');
    if (!bins.length || el.clientWidth < 120) return;
    const w = el.clientWidth-36, h = el.clientHeight-24, x = 33, y = 14;
    const pw = w-x-19, ph = h-y-31;
    const counts = bins.map(b => amount(b.rows)), threats = bins.map(b => amount(b.rows,flagged));
    const peak = Math.max(4,...counts), step = Math.pow(10, Math.floor(Math.log10(peak/4)));
    const max = Math.ceil(peak/4/step)*step*4;
    let grid = '';
    for (let i=0;i<=4;i++) {
      const cy = y+ph*i/4;
      grid += `<text text-anchor="end" x="${x-10}" y="${cy+4}">${fmt(max-i*max/4)}</text>
        <path d="M${x} ${cy}h${pw}" stroke="var(--line)" stroke-dasharray="4 4"/>`;
    }
    const labels = Math.min(bins.length,Math.max(3,Math.floor(pw/66)+1));
    for (let j=0;j<labels;j++) {
      const i = j*(bins.length-1)/(labels-1);
      grid += `<text text-anchor="middle" x="${x+i*pw/(bins.length-1)}" y="${h-6}">${dateLabel(bins[Math.round(i)].date)}</text>`;
    }
    el.innerHTML = `<svg role="img" aria-label="Analysis and flagged counts by UTC date" viewBox="0 0 ${w} ${h}">${grid}
      ${curve(counts,'analyzed','var(--teal)',x,y,pw,ph,max,2.5)}
      ${curve(threats,'flagged','var(--amber)',x,y,pw,ph,max,2)}
      <g id="cursor"></g></svg><div class="tip" hidden></div>`;
    const tip = el.querySelector('.tip');
    el.onpointermove = e => {
      const pos = e.clientX-el.querySelector('svg').getBoundingClientRect().left;
      const i = Math.min(bins.length-1,Math.max(0,Math.round((pos-x)*(bins.length-1)/pw)));
      const px = x+i*pw/(bins.length-1);
      $('cursor').innerHTML = `<path stroke="var(--gray)" stroke-dasharray="4 4" d="M${px} ${y}v${ph}"/>
        <circle cx="${px}" cy="${y+ph-counts[i]*ph/max}" r="4" stroke="white" stroke-width="2" fill="var(--teal)"/>`;
      tip.hidden = false;
      tip.style.left = (px > w/2 ? px-126 : px+30)+'px';
      tip.innerHTML = `<b>${dateLabel(bins[i].date)} UTC</b><br>${counts[i]} analyzed<br>${threats[i]} flagged`;
    };
    el.onpointerleave = () => { tip.hidden = true; $('cursor').replaceChildren(); };
  }

  function providers() {
    $('sources').innerHTML = Object.entries(data.providers).map(([name,enabled]) => {
      const statuses = remote ? data.outcomes.filter(o=>o[0]===name) : rangeRows.map(r=>r.sources[name]).filter(Boolean).map(s=>[name,s,1]);
      const sum = test => statuses.reduce((n,[,s,c])=>n+(test(s)?c:0),0);
      return `<article><h2>${esc(pretty(name))}</h2><span class="pill ${enabled?'low_risk':'unknown'}">${enabled?'Configured':'Disabled'}</span>
        <p>${sum(s=>!['disabled','skipped'].includes(s))} checks · ${sum(s=>s==='failed')} failures</p>
        <p>${remote?'Skipped · '+sum(s=>s==='skipped'):'Last status · '+esc(statuses[0]?.[1] || '—')}</p></article>`;
    }).join('');
  }

  function refresh(delay=0) {
    if (!remote) return render();
    const request = ++revision;
    clearTimeout(timer);
    timer = setTimeout(async () => {
      try {
        const result = await post(remote, query());
        if (request !== revision) return;
        Object.assign(data,result);
        page = result.page;
        $('error').hidden=true;
        render(true);
      } catch(error) {
        $('error').hidden=false;
        $('error').textContent=error.message;
      }
    },delay);
  }

  function table() {
    const q = $('search').value.toLowerCase().trim();
    if (remote) filtered = data.rows;
    else {
    filtered = rangeRows.filter(r => (section !== 'review'||r.requires_review) && label(r).toLowerCase().includes(q)
      && (!$('verdict').value || r.verdict === $('verdict').value));
    filtered.sort((a,b) => {
      if (sort === 'time') return direction * (Date.parse(a.at)-Date.parse(b.at));
      if (a.risk_score == null || b.risk_score == null) return Number(a.risk_score==null)-Number(b.risk_score==null);
      return direction*(a.risk_score-b.risk_score);
    });
    }
    const total = remote ? data.total : filtered.length;
    const limit = section === 'overview' ? 6 : 15;
    page = Math.min(page, Math.max(0,Math.ceil(total/limit)-1));
    const start = page * limit;
    const visible = remote ? filtered : filtered.slice(start,start+limit);
    $('rows').innerHTML = visible.map((r,i) => {
      const symbol = {url:'url',hash:'hash',ip:'ip',asn:'ip'}[r.indicator_type] || 'globe';
      const n = r.risk_score;
      const score = n == null ? '—' : `<div class="row score"><b>${Math.round(n)}</b><svg viewBox="0 0 100 5" preserveAspectRatio="none"><rect width="${Number(n)}" height="5" fill="var(--${n>=80?'red':n>=50?'amber':'teal'})"/></svg></div>`;
      return `<tr data-index="${remote?i:i+start}"><td><button title="${esc(label(r))}">${icon(symbol)}<span>${esc(label(r))}</span></button></td>
        <td>${esc(types[r.indicator_type]||'—')}</td><td>${badge(r.verdict)}</td><td>${score}</td>
        <td>${dateLabel(r.at)}, ${esc(r.at.slice(11,16))} UTC</td><td>${icon('right')}</td></tr>`;
    }).join('');
    $('prev').disabled = !page;
    $('next').disabled = start+limit >= total;
    $('export').disabled = !filtered.length;
    $('empty').hidden = !!visible.length;
    $('empty').querySelector('h2').textContent = data.rows.length ? 'No matching analyses' : 'No analyses yet';
    $('empty').querySelector('p').textContent = data.rows.length ? 'Try a different date range or filter.' : 'Select Analyze indicator to start your first check.';
    $('count').textContent = filtered.length ? `${start+1}–${start+visible.length} of ${fmt(total)}` : '0 results';
  }

  function details(title, html) {
    $('detailBody').removeAttribute('data-uid');
    $('detailTitle').textContent = title;
    $('detailBody').innerHTML = html;
    $('detail').showModal();
  }

  async function show(r) {
    const fields = [
      ['Verdict',names[r.verdict]],['Manual review',r.requires_review?'Required':'Not requested'],
      ['Status',pretty(r.status)],['Analyzed',r.at],['Risk score',r.risk_score ?? 'Unknown'],
      ['Local URL score',r.classification_score ?? '—'], ['Coverage',pct(r.coverage)],['Confidence',pct(r.confidence)],
      ['Reasons',r.decision_reasons.map(pretty).join(', ')],['Indicators',r.indicators.join(', ')||'None'],
      ['Provider states',Object.entries(r.sources).map(([k,v])=>pretty(k)+' · '+v).join(', ')||'None'],
      ['Profile',r.profile],['Scoring version',r.scoring_version],['Classifier',r.classifier || '—']
    ];
    details(label(r),'<dl>'+fields.map(([k,v])=>'<div><dt>'+k+'</dt><dd>'+esc(v)+'</dd></div>').join('')+'</dl>');
    const target = $('detailBody');
    target.dataset.uid = r.analysis_id;
    try {
      const info = remote ? await post(remote,{uid:r.analysis_id}) : {
        history:data.rows.filter(x=>x.target===r.target).slice(0,50).map(x=>[x.at,x.verdict,x.risk_score])
      };
      if (target.dataset.uid !== r.analysis_id) return;
      const block = (title,lines) => lines?.length ? '<h3>'+title+'</h3><div class="timeline">'+lines.map(line=>'<p>'+line+'</p>').join('')+'</div>' : '';
      target.insertAdjacentHTML('beforeend',
        block('Provider evidence',info.evidence?.map(([name,status,d])=>esc(pretty(name))+' · '+esc(status)+' <b>'+esc(d.reputation ?? '—')+'</b>')) +
        block('Recent history',info.history.map(([at,v,risk])=>esc(at.slice(0,16).replace('T',' '))+' UTC '+badge(v)+' '+esc(risk ?? '—'))) +
        block('Related indicators',info.related?.map(esc)) +
        block('Audit trail',info.audit?.map(([at,action,actor])=>esc(at.slice(0,10)+' · '+action+' · '+actor))));
    } catch { target.insertAdjacentHTML('beforeend','<p>History unavailable.</p>'); }
  }

  if (remote) pages.insights=['Analytics','Workspace analytics','Indicator inventory, review outcomes and operations across all retained data.'];
  async function insights() {
    try {
      const response=await fetch(document.body.dataset.insights,{cache:'no-store'});
      if (!response.ok) throw new Error();
      const result=await response.json();
      const line=(key,value)=>'<div class="metric"><span>'+esc(key)+'</span><strong>'+esc(value)+'</strong></div>';
      const panel=(title,html,empty='No records yet')=>'<article><h2>'+title+'</h2>'+(html||'<p>'+empty+'</p>')+'</article>';
      const entries=obj=>Object.entries(obj).map(([k,n])=>line(types[k]||pretty(k),typeof n==='number'?fmt(n):n)).join('');
      const outcome=result.quality.map(r=>line(pretty(r.verdict)+' → '+pretty(r.label),fmt(r.count))).join('');
      const feeds=result.feeds.map(([name,status,active,stale,expired])=>line(name+' · '+pretty(status),[active||0,stale||0,expired||0].join(' / '))).join('');
      $('insights').innerHTML=panel('Indicator types',entries(result.indicators))+
        panel('Indicator lifecycle',entries(result.lifecycle))+
        panel('Case status',entries(result.cases))+
        panel('Verdict → verified outcome',outcome,'Record a verified outcome in an alert to start.')+
        panel('Feeds · active / stale / expired',feeds,'No managed feeds configured.')+
        panel('Configuration',entries(result.settings))+
        (result.jobs?panel('Background checks',entries(result.jobs)):'')+
        (result.audit?panel('Recent audit events',result.audit.map(([at,action,actor])=>line(at.slice(0,16).replace('T',' ')+' · '+actor,action)).join('')):'');
    } catch {
      $('insights').replaceChildren();
      $('error').hidden=false;
      $('error').textContent='Could not load analytics. Check your access.';
    }
  }

  const operations = ['alert','incident','investigation'];
  if (remote) for (const kind of operations) {
    const title=pretty(kind)+'s';
    pages[kind]=[title,title,'Review ownership, priority and deadlines across all retained activity.'];
  }
  let casePage=0, caseStatus='';
  const states=['new','acknowledged','investigating','resolved','false_positive','suppressed'];
  const options=(values,selected)=>values.map(v=>'<option value="'+v+'" '+(v===selected?'selected':'')+'>'+pretty(v)+'</option>').join('');
  async function worklist() {
    try {
      const kind=section;
      const rows=await post(document.body.dataset.cases,{kind,page:casePage,status:caseStatus});
      if (kind!==section) return;
      const toolbar='<div class="row head"><h2>Work queue</h2><div class="spacer"></div><select aria-label="Status" id="state"><option value="">All statuses</option>'+options(states,caseStatus)+'</select></div>';
      $('cases').innerHTML=toolbar+(rows.map((r,i)=>
        '<button class="case" data-case="'+i+'"><span class="pill '+(['high','critical'].includes(r.priority)?'malicious':'suspicious')+'">'+esc(pretty(r.priority))+'</span>'+
        '<span><b>'+esc(r.target)+'</b><small>'+esc(pretty(r.status))+' · '+r.occurrences+' observations</small></span>'+
        '<span>'+esc(r.owner||'Unassigned')+'<small>'+esc(r.due_at?'Due '+r.due_at.slice(0,16).replace('T',' ')+' UTC':'No deadline')+'</small></span>'+icon('right')+'</button>').join('') || '<p class="head">No matching records.</p>')+
        '<div class="row pager">Page '+(casePage+1)+'<div class="spacer"></div><button id="backPage">Previous</button><button id="morePage">Next</button></div>';
      $('state').onchange=()=>{caseStatus=$('state').value;casePage=0;worklist();};
      $('backPage').disabled=!casePage;
      $('morePage').disabled=rows.length<25;
      $('backPage').onclick=()=>{casePage--;worklist();};
      $('morePage').onclick=()=>{casePage++;worklist();};
      $('cases').querySelectorAll('[data-case]').forEach(btn=>btn.onclick=()=>editCase(rows[btn.dataset.case]));
    } catch (e) { $('error').hidden=false; $('error').textContent=e.message; }
  }

  async function editCase(row) {
    try {
      const info=await post(document.body.dataset.cases,{id:row.id});
      const timeline=rows=>rows.map(([actor,at,text])=>'<p>'+esc(actor)+' · '+esc(at.slice(0,10))+'<br>'+esc(text)+'</p>').join('');
      details(row.target,`<form id="updateCase">
        <label>Status<select name="status">${options(states,row.status)}</select></label>
        <label>Priority<select name="priority">${options(['low','medium','high','critical'],row.priority)}</select></label>
        <label>Owner<input name="owner" maxlength="96" value="${esc(row.owner)}" placeholder="Unassigned"></label>
        <label>Deadline (UTC)<input type="datetime-local" name="due_at" value="${esc(row.due_at?.slice(0,16))}"></label>
        <label>Open related record<select name="promote"><option value="">None</option>${options(operations.filter(k=>k!==row.kind&&k!=='alert'))}</select></label>
        <label>Verified outcome<select name="label"><option value="">Leave unchanged</option>${options(['malicious','benign','uncertain'])}</select></label>
        <label>Internal note<textarea class="entry" name="ti_note" maxlength="2000" placeholder="Keep credentials and private URLs out of notes."></textarea></label>
        <p role="alert"></p><button class="primary">Save changes</button></form>
        <h3>Notes</h3><div class="timeline">${timeline(info.notes)||'No notes yet'}</div>
        <h3>Activity</h3><div class="timeline">${timeline(info.events)}</div>`);
      if (role==='viewer') $('updateCase').hidden=true;
      if (role==='analyst') {
        for (const name of ['owner','due_at','priority','promote']) $('updateCase').elements[name].disabled=true;
        $('updateCase').querySelector('option[value="suppressed"]').disabled=true;
      }
      $('updateCase').onsubmit=async e=>{
        e.preventDefault();
        const form=e.currentTarget, values=Object.fromEntries(new FormData(form));
        values.due_at=values.due_at?values.due_at+':00Z':null;
        try {
          await post(document.body.dataset.change,{...values,id:row.id,lock_version:row.lock_version});
          $('detail').close();
          worklist();
        } catch { form.querySelector('p').textContent='Could not save. Check access or refresh to see recent changes.'; }
      };
    } catch (e) { $('error').hidden=false; $('error').textContent=e.message; }
  }

  function render(loaded=false) {
    const key = location.hash.slice(1);
    section = Object.hasOwn(pages,key) ? key : 'overview';
    if (remote && !loaded) return refresh();
    const [nav,title,description] = pages[section];
    $('title').textContent = title;
    $('subtitle').textContent = description;
    $('crumb').textContent = nav;
    document.title = title + ' · Threat Intelligence';
    document.querySelectorAll('[data-nav]').forEach(el => {
      el.classList.toggle('selected',el.dataset.nav === section);
      el.setAttribute('aria-current', el.dataset.nav === section ? 'page':'false');
    });
    $('overview').hidden = section !== 'overview';
    $('sources').hidden = section !== 'sources';
    const analytics=section==='insights';
    $('insights').hidden=!analytics;
    const ops=operations.includes(section);
    $('cases').hidden=!ops;
    $('range').parentElement.hidden=ops || analytics;
    $('records').hidden=ops || analytics || section==='sources';
    $('retention').hidden=ops || analytics;
    if (analytics) { insights(); return; }
    if (ops) { worklist(); return; }
    $('recordsTitle').textContent = section === 'overview' ? 'Recent analyses' : 'Results';
    const end = Math.floor(Date.now()/day)*day;
    const days = Number($('range').value);
    const observations = remote ? data.daily.map(([at,verdict,count])=>({at,verdict,count})) : data.rows;
    const span = days || Math.max(7,1+Math.ceil((end - observations.reduce((min,r)=>Math.min(min,Date.parse(r.at)),end))/day));
    const width = Math.ceil(span/31);
    const count = Math.ceil(span/width);
    const start = end-(span-1)*day;
    rangeRows = observations.filter(r => !days || Date.parse(r.at)>=start);
    bins = Array.from({length:count},(_,i)=>({date:start+i*width*day,rows:[]}));
    for (const row of rangeRows) {
      const i = Math.floor((Date.parse(row.at)-start)/(width*day));
      if (bins[i]) bins[i].rows.push(row);
    }
    $('badge').textContent = fmt(remote?data.reviews:rangeRows.filter(r=>r.requires_review).length);
    $('retention').textContent = remote ? fmt(amount(rangeRows))+' analyses in range · UTC · JSON export up to 1,000 rows' : data.limit ? `Showing retained activity · ${fmt(data.rows.length)} of ${fmt(data.limit)} records stored · UTC`+(width>1?` · Chart groups ${width} days over the last ${span} days`:'') : '';
    if (section === 'overview') stats();
    if (section === 'sources') providers(); else table();
  }

  async function load() {
    if (loading) return;
    loading = true;
    $('refresh').disabled = true;
    try {
      const response = await fetch(document.body.dataset.activity, {cache:'no-store'});
      if (!response.ok) throw new Error();
      data = await response.json();
      $('error').hidden = true;
      render();
      $('updated').textContent = 'Updated ' + new Date().toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'});
    } catch {
      $('error').hidden = false;
      $('error').textContent = 'Could not load activity. Check access and refresh.';
      $('updated').textContent = 'Unavailable';
    } finally {
      loading = false;
      $('refresh').disabled = false;
    }
  }
  $('form').onsubmit = async e => {
    e.preventDefault();
    const btn = e.submitter || $('form').querySelector('button');
    btn.disabled = true;
    btn.textContent = 'Analyzing…';
    $('invalid').textContent = '';
    try {
      const csrf = document.querySelector('meta[name="csrf-token"]');
      const response = await fetch(document.body.dataset.analyze,{
        method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf?.content||''},
        body:JSON.stringify({ti_indicator:$('batch').checked ? $('targets').value.trim().split(/\r?\n/).map(s=>s.trim()).filter(Boolean) : $('indicator').value.trim()})
      });
      if (!response.ok) {
        $('invalid').textContent = [400,422].includes(response.status) ? 'Invalid indicator. Check the format.' : 'Analysis unavailable. Refresh and check access.';
        return;
      }
      const result = await response.json();
      $('scan').close();
      $('form').reset();
      $('search').value = $('verdict').value = '';
      page = 0; sort = 'time'; direction = -1;
      $('risk').textContent='Risk score ↕';
      $('time').textContent='Analyzed ↓';
      if (section !== 'overview') location.hash = 'list';
      await load();
      if (result.results) details('Batch results',result.results.map(r=>'<p>'+esc(label(r))+' '+badge(r.verdict)+' · '+esc(pretty(r.status))+'</p>').join(''));
      else show(result);
    } catch { $('invalid').textContent = 'Unable to analyze the indicator.'; }
    finally { btn.disabled = false; btn.textContent = 'Analyze'; }
  };
  $('rows').onclick = e => { const tr=e.target.closest('tr'); if(tr)show(filtered[Number(tr.dataset.index)]); };
  $('open').onclick = () => { $('invalid').textContent=''; $('scan').showModal(); $('indicator').focus(); };
  document.querySelectorAll('dialog').forEach(el=>{
    el.querySelector('.close').onclick=()=>el.close();
    el.addEventListener('click',e=>{if(e.target===el && !el.matches(':hover'))el.close();});
  });
  $('batch').onchange=()=>{
    const batch=$('batch').checked;
    $('indicator').hidden=batch;
    $('indicator').required=!batch;
    $('targets').hidden=!batch;
    $('targets').required=batch;
  };
  $('scan').onclose = () => { $('form').reset(); $('batch').onchange(); };
  setInterval(()=>{if ($('auto').checked && !document.hidden && !document.querySelector('dialog[open]')) load();},30000);
  $('search').oninput = $('verdict').onchange = () => { page=0; refresh(180); };
  $('range').onchange = () => { page=0; render(); };
  $('prev').onclick = () => { page--; refresh(); };
  $('next').onclick = () => { page++; refresh(); };
  for (const key of ['risk','time']) $(key).onclick = () => {
    direction = sort === key ? -direction : -1;
    sort = key;
    const arrow = direction < 0 ? ' ↓':' ↑';
    $('risk').textContent = 'Risk score'+(sort==='risk'?arrow:' ↕');
    $('time').textContent = 'Analyzed'+(sort==='time'?arrow:' ↕');
    page=0; refresh();
  };
  $('export').onclick = async () => {
    let rows = filtered;
    if (remote) {
      try { rows = (await post(remote,{...query(),limit:1000,page:0,summary:false})).rows; }
      catch(error){ $('error').hidden=false; $('error').textContent=error.message; return; }
    }
    const link=document.createElement('a');
    link.href=URL.createObjectURL(new Blob([JSON.stringify(rows,null,2)],{type:'application/json'}));
    link.download='threat-activity.json';
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  };
  $('help').onclick = () => details('Dashboard guide', `<p>Analyze an indicator to record a new decision. Select a row to inspect provider outcomes, local warnings and scoring details.</p>
    <p>Flagged counts include suspicious and malicious decisions. The review queue follows the manual review flag. Unknown means insufficient evidence. A missing warning cannot establish safety.</p>
    <p>Risk scores require reputation evidence. Local URL warnings are separate. Confidence reflects adjusted provider coverage.</p>
    <p>Profile · ${esc(data.profile)}<br>Scoring · ${esc(data.scoring)}<br>Feed storage · ${esc(data.storage)}<br>Expanded warnings · ${data.expanded?'On':'Off'}</p>`);
  function menu(open){ $('side').classList.toggle('visible',open); $('shade').hidden=!open; }
  $('menu').onclick=()=>menu(true);
  $('shade').onclick=$('side').onclick=()=>menu(false);
  document.addEventListener('keydown',e=>{ if(e.key==='Escape')menu(false); });
  window.addEventListener('hashchange',()=>{ casePage=0; caseStatus=''; page=0; $('verdict').value=$('search').value=''; render(); window.scrollTo(0,0); });
  function theme(dark){document.documentElement.classList.toggle('dark',dark); $('theme').innerHTML=icon(dark?'sun':'moon');}
  $('theme').onclick=()=>{const dark=!document.documentElement.classList.contains('dark');theme(dark);try{localStorage.setItem('ti-dark',String(dark));}catch{}};
  try {theme(localStorage.getItem('ti-dark')==='true');} catch {}
  $('refresh').onclick=load;
  new ResizeObserver(chart).observe($('activity'));
  render();
  load();
})();
