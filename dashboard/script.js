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
      const values = bins.map(bin => bin.rows.filter(test).length);
      const spark = curve(values,'s'+i,'var(--'+color+')',1,3,98,30,Math.max(...values,1),1.8);
      return `<article class="stat"><div class="row"><span class="tile ${color}">${icon(symbol)}</span>${title}</div>
      <div class="row"><strong>${fmt(rangeRows.filter(test).length)}</strong><svg class="spark" aria-hidden="true" viewBox="0 0 100 36" preserveAspectRatio="none">${spark}</svg></div></article>`;
    }).join('');
    const total = rangeRows.length;
    let offset = 0, arcs = '', labels = '';
    for (const [key,name] of Object.entries(names)) {
      const count = rangeRows.filter(r => r.verdict === key).length;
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
    const counts = bins.map(b => b.rows.length), threats = bins.map(b => b.rows.filter(flagged).length);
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
      const statuses = rangeRows.map(r=>r.sources[name]).filter(Boolean);
      return `<article><h2>${esc(pretty(name))}</h2><span class="pill ${enabled?'low_risk':'unknown'}">${enabled?'Configured':'Disabled'}</span>
        <p>${statuses.filter(s=>!['disabled','skipped'].includes(s)).length} checks · ${statuses.filter(s=>s==='failed').length} failures</p>
        <p>Last status · ${esc(statuses[0] || '—')}</p></article>`;
    }).join('');
  }

  function table() {
    const q = $('search').value.toLowerCase().trim();
    filtered = rangeRows.filter(r => (section !== 'review'||r.requires_review) && label(r).toLowerCase().includes(q)
      && (!$('verdict').value || r.verdict === $('verdict').value));
    filtered.sort((a,b) => {
      if (sort === 'time') return direction * (Date.parse(a.at)-Date.parse(b.at));
      if (a.risk_score == null || b.risk_score == null) return Number(a.risk_score==null)-Number(b.risk_score==null);
      return direction*(a.risk_score-b.risk_score);
    });
    const limit = section === 'overview' ? 6 : 15;
    page = Math.min(page, Math.max(0,Math.ceil(filtered.length/limit)-1));
    const start = page * limit;
    const visible = filtered.slice(start,start+limit);
    $('rows').innerHTML = visible.map((r,i) => {
      const symbol = {url:'url',hash:'hash',ip:'ip',asn:'ip'}[r.indicator_type] || 'globe';
      const n = r.risk_score;
      const score = n == null ? '—' : `<div class="row score"><b>${Math.round(n)}</b><svg viewBox="0 0 100 5" preserveAspectRatio="none"><rect width="${Number(n)}" height="5" fill="var(--${n>=80?'red':n>=50?'amber':'teal'})"/></svg></div>`;
      return `<tr data-index="${i+start}"><td><button title="${esc(label(r))}">${icon(symbol)}<span>${esc(label(r))}</span></button></td>
        <td>${esc(types[r.indicator_type]||'—')}</td><td>${badge(r.verdict)}</td><td>${score}</td>
        <td>${dateLabel(r.at)}, ${esc(r.at.slice(11,16))} UTC</td><td>${icon('right')}</td></tr>`;
    }).join('');
    $('prev').disabled = !page;
    $('next').disabled = start+limit >= filtered.length;
    $('export').disabled = !filtered.length;
    $('empty').hidden = !!visible.length;
    $('empty').querySelector('h2').textContent = data.rows.length ? 'No matching analyses' : 'No analyses yet';
    $('empty').querySelector('p').textContent = data.rows.length ? 'Try a different date range or filter.' : 'Select Analyze indicator to start your first check.';
    $('count').textContent = filtered.length ? `${start+1}–${start+visible.length} of ${fmt(filtered.length)}` : '0 results';
  }

  function details(title, html) {
    $('detailTitle').textContent = title;
    $('detailBody').innerHTML = html;
    $('detail').showModal();
  }

  function show(r) {
    const fields = [
      ['Verdict',names[r.verdict]],['Manual review',r.requires_review?'Required':'Not requested'],
      ['Status',pretty(r.status)],['Analyzed',r.at],['Risk score',r.risk_score ?? 'Unknown'],
      ['Local URL score',r.classification_score ?? '—'], ['Coverage',pct(r.coverage)],['Confidence',pct(r.confidence)],
      ['Reasons',r.decision_reasons.map(pretty).join(', ')],['Indicators',r.indicators.join(', ')||'None'],
      ['Provider states',Object.entries(r.sources).map(([k,v])=>pretty(k)+' · '+v).join(', ')||'None'],
      ['Profile',r.profile],['Scoring version',r.scoring_version],['Classifier',r.classifier || '—']
    ];
    details(label(r),'<dl>'+fields.map(([k,v])=>'<div><dt>'+k+'</dt><dd>'+esc(v)+'</dd></div>').join('')+'</dl>');
  }

  function render() {
    const key = location.hash.slice(1);
    section = Object.hasOwn(pages,key) ? key : 'overview';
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
    $('records').hidden = section === 'sources';
    $('recordsTitle').textContent = section === 'overview' ? 'Recent analyses' : 'Results';
    const end = Math.floor(Date.now()/day)*day;
    const days = Number($('range').value);
    const span = days || Math.max(7,Math.min(366,1+Math.ceil((end - data.rows.reduce((min,r)=>Math.min(min,Date.parse(r.at)),end))/day)));
    const width = Math.ceil(span/31);
    const count = Math.ceil(span/width);
    const start = end-(span-1)*day;
    rangeRows = data.rows.filter(r => !days || Date.parse(r.at)>=start);
    bins = Array.from({length:count},(_,i)=>({date:start+i*width*day,rows:[]}));
    for (const row of rangeRows) {
      const i = Math.floor((Date.parse(row.at)-start)/(width*day));
      if (bins[i]) bins[i].rows.push(row);
    }
    $('badge').textContent = fmt(rangeRows.filter(r=>r.requires_review).length);
    $('retention').textContent = data.limit ? `Showing retained activity · ${fmt(data.rows.length)} of ${fmt(data.limit)} records stored · UTC`+(width>1?` · Chart groups ${width} days over the last ${span} days`:'') : '';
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
        body:JSON.stringify({ti_indicator:$('indicator').value.trim()})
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
      show(result);
    } catch { $('invalid').textContent = 'Unable to analyze the indicator.'; }
    finally { btn.disabled = false; btn.textContent = 'Analyze'; }
  };
  $('rows').onclick = e => { const tr=e.target.closest('tr'); if(tr)show(filtered[Number(tr.dataset.index)]); };
  $('open').onclick = () => { $('invalid').textContent=''; $('scan').showModal(); $('indicator').focus(); };
  document.querySelectorAll('dialog').forEach(el=>{
    el.querySelector('.close').onclick=()=>el.close();
    el.addEventListener('click',e=>{if(e.target===el && !el.matches(':hover'))el.close();});
  });
  $('scan').onclose = () => $('form').reset();
  $('search').oninput = $('verdict').onchange = () => { page=0; table(); };
  $('range').onchange = () => { page=0; render(); };
  $('prev').onclick = () => { page--; table(); };
  $('next').onclick = () => { page++; table(); };
  for (const key of ['risk','time']) $(key).onclick = () => {
    direction = sort === key ? -direction : -1;
    sort = key;
    const arrow = direction < 0 ? ' ↓':' ↑';
    $('risk').textContent = 'Risk score'+(sort==='risk'?arrow:' ↕');
    $('time').textContent = 'Analyzed'+(sort==='time'?arrow:' ↕');
    page=0; table();
  };
  $('export').onclick = () => {
    const link=document.createElement('a');
    link.href=URL.createObjectURL(new Blob([JSON.stringify(filtered,null,2)],{type:'application/json'}));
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
  window.addEventListener('hashchange',()=>{ page=0; $('verdict').value=$('search').value=''; render(); window.scrollTo(0,0); });
  function theme(dark){document.documentElement.classList.toggle('dark',dark); $('theme').innerHTML=icon(dark?'sun':'moon');}
  $('theme').onclick=()=>{const dark=!document.documentElement.classList.contains('dark');theme(dark);try{localStorage.setItem('ti-dark',String(dark));}catch{}};
  try {theme(localStorage.getItem('ti-dark')==='true');} catch {}
  $('refresh').onclick=load;
  new ResizeObserver(chart).observe($('activity'));
  render();
  load();
})();
