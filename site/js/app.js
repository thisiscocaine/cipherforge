(() => {
  const $ = (s, root=document) => root.querySelector(s);
  const $$ = (s, root=document) => [...root.querySelectorAll(s)];
  const esc = (s='') => String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  let user=null, team=null, events=[], selectedEvent=null, toastTimer=null;
  const toast = (message, bad=false) => { const el=$('#toast'); el.textContent=message; el.className=`toast show ${bad?'bad':''}`; clearTimeout(toastTimer); toastTimer=setTimeout(()=>el.classList.remove('show'),3600); };
  const message = (selector, text, bad=false) => { const el=$(selector); if(!el) return; el.textContent=text; el.className=`form-message ${text?'visible':''} ${bad?'bad':''}`; };
  const dateTime = (ts) => ts ? new Date(ts*1000).toLocaleString() : 'Schedule not set';
  const setAuthTab = (name) => {
    $$('[data-auth-tab]').forEach(b=>b.classList.toggle('active',b.dataset.authTab===name));
    ['login','register','recover'].forEach(t=>$('#'+t+'Form').classList.toggle('hidden',t!==name)); message('#authMessage','');
  };
  async function checkApi() {
    const el=$('#apiStatus');
    try { const d=await CFAPI.get('/api/health'); el.innerHTML='<i></i> API online'; el.classList.add('online'); document.title=`CipherForge ${d.version} — Global Cyber Arena`; }
    catch { el.innerHTML='<i></i> API offline'; el.classList.remove('online'); }
  }
  async function loadEvents() {
    try { const d=await CFAPI.get('/api/events'); events=d.events||[]; renderEvents(); fillLeaderboardScopes(); }
    catch(e) { $('#eventsList').innerHTML=`<p class="muted">${esc(e.message)}</p>`; }
  }
  function renderEvents() {
    const el=$('#eventsList');
    if(!events.length) { el.innerHTML='<div class="empty-mini"><b>No published events yet.</b><span>An organizer can create the first event from the admin console.</span></div>'; return; }
    el.innerHTML=events.map(ev=>`<article class="event-item"><div class="event-symbol">${ev.status==='live'?'●':'◈'}</div><div class="event-copy"><div class="event-meta"><span class="tag ${ev.status==='live'?'tag-green':''}">${esc(ev.status.toUpperCase())}</span><small>${Number(ev.teams)||0} teams · ${Number(ev.challenges)||0} challenges</small></div><b>${esc(ev.name)}</b><p>${esc(ev.description||'')}</p><small>${dateTime(ev.starts_at)}</small></div><button class="btn btn-outline btn-small" data-open-event="${esc(ev.slug)}">Open ↗</button></article>`).join('');
    el.querySelectorAll('[data-open-event]').forEach(b=>b.addEventListener('click',()=>openEvent(b.dataset.openEvent)));
  }
  function fillLeaderboardScopes() {
    const select=$('#leaderboardScope'), current=select.value;
    select.innerHTML='<option value="">All events</option>'+events.map(e=>`<option value="${esc(e.slug)}">${esc(e.name)}</option>`).join('');
    if([...select.options].some(o=>o.value===current)) select.value=current;
  }
  async function loadLeaderboard() {
    const scope=$('#leaderboardScope').value, path='/api/leaderboard'+(scope?`?event=${encodeURIComponent(scope)}`:'');
    try { const d=await CFAPI.get(path), entries=d.entries||[]; $('#leaderboardBody').innerHTML=entries.length?entries.map((r,i)=>`<tr><td class="rank">${i+1<10?'0'+(i+1):i+1}</td><td><b>${esc(r.name)}</b></td><td class="score">${Number(r.points).toLocaleString()}</td><td>${Number(r.solves)}</td></tr>`).join(''):'<tr><td colspan="4" class="muted">No verified solves yet.</td></tr>'; }
    catch(e) { $('#leaderboardBody').innerHTML=`<tr><td colspan="4" class="muted">${esc(e.message)}</td></tr>`; }
  }
  async function loadTeam() {
    if(!user) return;
    try {
      const d=await CFAPI.get('/api/teams'); team=d.team;
      $('#noTeamPanel').classList.toggle('hidden',!!team); $('#teamDetails').classList.toggle('hidden',!team);
      if(team) {
        $('#teamName').textContent=team.name; $('#teamMeta').textContent=`${team.role.toUpperCase()} · ${team.member_count} MEMBER${team.member_count===1?'':'S'}`;
        $('#statMembers').textContent=team.member_count; $('#statTeamName').textContent=team.name;
        $('#rotateCodeBtn').classList.toggle('hidden',team.role!=='owner'); $('#transferTeamForm').classList.toggle('hidden',team.role!=='owner'||team.member_count<2);
        $('#memberList').innerHTML=(d.members||[]).map(m=>`<div class="member-row"><span class="avatar avatar-small">${esc(m.handle.slice(0,1).toUpperCase())}</span><b>${esc(m.handle)}</b><small>${esc(m.role.toUpperCase())}</small></div>`).join('');
      } else { $('#statMembers').textContent='0'; $('#statTeamName').textContent='No team yet'; }
    } catch(e) { message('#teamMessage',e.message,true); }
  }
  async function loadMe() {
    try {
      const d=await CFAPI.get('/api/me'); user=d.user; team=d.team;
      $('#authPanel').classList.add('hidden'); $('#dashboard').classList.remove('hidden'); $('#logoutBtn').classList.remove('hidden');
      $('#welcomeHandle').textContent=user.handle; $('#userHandle').textContent=user.handle; $('#avatarInitial').textContent=user.handle.slice(0,1).toUpperCase();
      $('#userRole').textContent=d.isAdmin?'ADMINISTRATOR':'COMPETITOR'; $('#adminLink').classList.toggle('hidden',!d.isAdmin);
      $('#statPoints').textContent=Number(d.stats.points).toLocaleString(); $('#statSolves').textContent=d.stats.solves; $('#statEvents').textContent=d.stats.events;
      await loadTeam(); renderCertificates(d.certificates||[]); await loadLeaderboard();
    } catch { user=null; team=null; $('#authPanel').classList.remove('hidden'); $('#dashboard').classList.add('hidden'); $('#logoutBtn').classList.add('hidden'); }
  }
  function renderCertificates(certs) {
    const el=$('#certificateList');
    if(!certs.length) { el.innerHTML='<p class="muted">Certificates appear after an organizer issues event credentials.</p>'; return; }
    el.innerHTML=certs.map(c=>`<div class="certificate-row"><span class="cert-icon">✧</span><div><b>${esc(c.event_name)}</b><small>Issued ${dateTime(c.issued_at)}</small></div><a class="text-link" href="/certificate.html?id=${encodeURIComponent(c.id)}&sig=${encodeURIComponent(c.signature_hash)}">Verify ↗</a></div>`).join('');
  }
  async function refreshDashboard() { await loadMe(); await loadEvents(); await loadLeaderboard(); }
  async function openEvent(slug) {
    selectedEvent=slug; const event=events.find(e=>e.slug===slug); $('#arenaTitle').textContent=event?.name||slug; $('#arenaStatus').textContent=(event?.status||'EVENT').toUpperCase(); $('#arenaStatus').classList.toggle('tag-green',event?.status==='live'); $('#arenaEmpty').classList.add('hidden'); $('#challengeList').innerHTML='<div class="skeleton"></div>';
    if(!user) { $('#challengeList').innerHTML='<div class="empty-state">Log in to enter this competition.</div>'; return; }
    if(!team) { $('#challengeList').innerHTML='<div class="empty-state">Create or join a team before entering an event.</div>'; return; }
    try {
      const d=await CFAPI.get(`/api/events/${encodeURIComponent(slug)}/challenges`); renderChallenges(d.challenges||[]);
    } catch(e) {
      if(e.message.includes('Register a team')) {
        $('#challengeList').innerHTML=`<div class="event-entry"><div><b>Register ${esc(team.name)} for this event</b><p class="muted">Only the team owner can register a team.</p></div><button class="btn btn-primary" id="registerEventBtn" ${team.role!=='owner'?'disabled':''}>Register team →</button></div>`;
        $('#registerEventBtn')?.addEventListener('click',async()=>{try{await CFAPI.post(`/api/events/${encodeURIComponent(slug)}/register`,{});toast('Team registered. Loading challenges.');await openEvent(slug);await loadEvents();}catch(x){toast(x.message,true);}});
      } else $('#challengeList').innerHTML=`<div class="empty-state">${esc(e.message)}</div>`;
    }
  }
  function renderChallenges(challenges) {
    const el=$('#challengeList');
    if(!challenges.length) { el.innerHTML='<div class="empty-state">No challenges attached to this event yet.</div>'; return; }
    el.innerHTML=challenges.map((c,i)=>`<article class="challenge-card ${c.solved?'is-solved':''}"><div class="challenge-number">${String(i+1).padStart(2,'0')}</div><div class="challenge-main"><div class="challenge-meta"><span>${esc(c.category)}</span><span class="difficulty diff-${esc(c.difficulty.toLowerCase())}">${esc(c.difficulty)}</span>${c.dynamic_flag?'<span class="tag">TEAM FLAG</span>':''}</div><h4>${esc(c.title)} ${c.solved?'<span class="solved-mark">✓ SOLVED</span>':''}</h4><p>${esc(c.description)}</p><details class="evidence"><summary>Challenge evidence / artifact</summary><pre>${esc(c.evidence||'No artifact provided.')}</pre></details>${c.hint?`<details class="hint-details"><summary>Reveal hint</summary><p>${esc(c.hint)}</p></details>`:''}<form class="flag-form" data-challenge="${esc(c.slug)}"><input name="flag" autocomplete="off" spellcheck="false" placeholder="CF{your_flag_here}" maxlength="256" ${c.solved?'disabled':''} required><button class="btn ${c.solved?'btn-quiet':'btn-primary'} btn-small" type="submit" ${c.solved?'disabled':''}>${c.solved?'Solved':'Submit flag'}</button><span class="flag-result" aria-live="polite"></span></form></div><div class="challenge-points"><b>${Number(c.points)}</b><small>PTS</small></div></article>`).join('');
    el.querySelectorAll('.flag-form').forEach(form=>form.addEventListener('submit',async(ev)=>{ev.preventDefault();const input=form.elements.flag,button=form.querySelector('button'),result=form.querySelector('.flag-result');button.disabled=true;button.textContent='Checking…';result.textContent='';try{const d=await CFAPI.post(`/api/events/${encodeURIComponent(selectedEvent)}/solve`,{challengeSlug:form.dataset.challenge,flag:input.value});if(d.correct){result.textContent=d.alreadySolved?'Already solved':`✓ +${d.points} points`;result.className='flag-result good';input.disabled=true;button.textContent='Solved';button.className='btn btn-quiet btn-small';toast(d.message||'Correct flag.');await loadLeaderboard();await loadMe();}else{result.textContent='Incorrect flag';result.className='flag-result bad';button.disabled=false;button.textContent='Try again';}}catch(e){result.textContent=e.message;result.className='flag-result bad';button.disabled=false;button.textContent='Try again';}}));
  }
  function bindForms() {
    $$('[data-auth-tab]').forEach(b=>b.addEventListener('click',()=>setAuthTab(b.dataset.authTab)));
    $('#loginForm').addEventListener('submit',async e=>{e.preventDefault();const f=new FormData(e.currentTarget);message('#authMessage','Logging in…');try{await CFAPI.login({handle:f.get('handle'),password:f.get('password')});e.currentTarget.reset();message('#authMessage','');await refreshDashboard();toast('Welcome to CipherForge.');}catch(x){message('#authMessage',x.message,true);}});
    $('#registerForm').addEventListener('submit',async e=>{e.preventDefault();const f=new FormData(e.currentTarget);message('#authMessage','Creating your account…');try{const d=await CFAPI.register({handle:f.get('handle'),password:f.get('password')});e.currentTarget.reset();$('#recoveryCodeText').textContent=d.recoveryCode;$('#oneTimeRecovery').classList.remove('hidden');await refreshDashboard();toast('Account created. Save your recovery code offline.');}catch(x){message('#authMessage',x.message,true);}});
    $('#recoverForm').addEventListener('submit',async e=>{e.preventDefault();const f=new FormData(e.currentTarget);message('#authMessage','Verifying recovery code…');try{const d=await CFAPI.recover({handle:f.get('handle'),recoveryCode:f.get('recoveryCode'),newPassword:f.get('newPassword')});e.currentTarget.reset();message('#authMessage',`Password reset. Save your new recovery code: ${d.recoveryCode}`);toast('Password reset; previous sessions revoked.');}catch(x){message('#authMessage',x.message,true);}});
    $('#createTeamForm').addEventListener('submit',async e=>{e.preventDefault();const f=new FormData(e.currentTarget);try{const d=await CFAPI.post('/api/teams',{name:f.get('name')});e.currentTarget.reset();message('#teamMessage',`Team created. Save this invite code and share privately: ${d.joinCode}`);await loadTeam();await loadMe();toast('Team created.');}catch(x){message('#teamMessage',x.message,true);}});
    $('#joinTeamForm').addEventListener('submit',async e=>{e.preventDefault();const f=new FormData(e.currentTarget);try{const d=await CFAPI.post('/api/teams/join',{joinCode:f.get('joinCode')});e.currentTarget.reset();message('#teamMessage',`Joined ${d.team.name}.`);await loadTeam();await loadMe();toast('Joined team.');}catch(x){message('#teamMessage',x.message,true);}});
    $('#rotateCodeBtn').addEventListener('click',async()=>{try{const d=await CFAPI.post('/api/teams/rotate-code',{});message('#teamMessage',`New invite code (previous code is invalid): ${d.joinCode}`);}catch(e){message('#teamMessage',e.message,true);}});
    $('#transferTeamForm').addEventListener('submit',async e=>{e.preventDefault();const f=new FormData(e.currentTarget);if(!confirm(`Transfer team ownership to ${f.get('handle')}?`))return;try{const d=await CFAPI.post('/api/teams/transfer',{handle:f.get('handle')});message('#teamMessage',`Ownership transferred to ${d.newOwner}.`);await loadTeam();}catch(x){message('#teamMessage',x.message,true);}});
    $('#copyRecoveryBtn').addEventListener('click',async()=>{try{await navigator.clipboard.writeText($('#recoveryCodeText').textContent);toast('Recovery code copied. Store it offline.');}catch{toast('Clipboard unavailable; select and copy the code manually.',true);}});
    $('#leaveTeamBtn').addEventListener('click',async()=>{if(!confirm('Leave your current team?'))return;try{await CFAPI.post('/api/teams/leave',{});message('#teamMessage','You left the team.');await loadTeam();await loadMe();}catch(e){message('#teamMessage',e.message,true);}});
    $('#logoutBtn').addEventListener('click',async()=>{await CFAPI.logout();user=null;team=null;selectedEvent=null;$('#dashboard').classList.add('hidden');$('#authPanel').classList.remove('hidden');$('#logoutBtn').classList.add('hidden');$('#challengeList').innerHTML='';toast('You have logged out.');});
    $('#leaderboardScope').addEventListener('change',loadLeaderboard);
  }
  async function boot() {
    $('#year').textContent=new Date().getFullYear(); bindForms(); await checkApi(); await loadEvents(); await loadLeaderboard(); await loadMe();
    if(location.hash==='#arena') $('#arena').scrollIntoView({behavior:'smooth'});
    setInterval(()=>{checkApi();loadEvents();loadLeaderboard();},30000);
  }
  document.addEventListener('DOMContentLoaded',boot);
})();
