"use strict";
const $ = id => document.getElementById(id);
const S = { user:null, csrf:null, docId:null, status:null, meta:null, categories:[], ents:[], included:new Set(),
  revision:0, nextPage:0, pageSize:6, loading:false, pollTimer:null, observer:null, focusId:null };
const esc = x => String(x ?? "").replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function info(message, okay=false){ $('feedback').textContent = message; $('feedback').className = 'feedback' + (okay?' ok':''); }
function view(panel){ for(const id of ['uploadPanel','progressPanel','reviewPanel','completePanel']) $(id).hidden = id !== panel;
  $('step1').classList.toggle('active', panel==='uploadPanel');$('step2').classList.toggle('active', panel==='reviewPanel');$('step3').classList.toggle('active', panel==='completePanel'); }
async function request(path, options={}){
  const mutation = options.method && options.method !== 'GET';
  const headers = {...(options.headers||{})};
  if(mutation) headers['X-CSRF-Token'] = S.csrf;
  const response = await fetch(path, {...options, headers, credentials:'same-origin', cache:'no-store'});
  if(response.status===401){ throw Error('Sesi login berakhir. Silakan masuk ulang.'); }
  if(!response.ok){let detail=`HTTP ${response.status}`;try{const data=await response.json();detail=data.detail||detail;}catch(_){};throw Error(detail);}
  return response;
}
async function json(path,options={}){return (await request(path,options)).json();}
function stopPolling(){if(S.pollTimer){clearTimeout(S.pollTimer);S.pollTimer=null;}}
function reset(){stopPolling();S.docId=null;S.ents=[];S.meta=null;S.nextPage=0;S.revision=0;S.loading=false;S.focusId=null;
  if(S.observer){S.observer.disconnect();S.observer=null;} $('pagesHost').replaceChildren();$('lazySentinel').textContent='';$('fileInput').value='';view('uploadPanel');}
async function boot(){
  try{const data=await json('/auth/me');S.user=data;S.csrf=data.csrf;$('userBadge').textContent=`Editor: ${data.name} (${data.email})`;
    $('loginBtn').hidden=true;$('logoutBtn').hidden=false;$('loginPanel').hidden=true;$('workspace').hidden=false;
    const c=await json('/api/categories');S.categories=c.categories;S.included=new Set(c.categories.map(x=>x.id));renderCategories();view('uploadPanel');
  }catch(_){ $('loginPanel').hidden=false;$('workspace').hidden=true; }
}
$('logoutBtn').onclick=async()=>{try{await json('/auth/logout',{method:'POST'});}catch(e){}location.reload();};
$('fileInput').onchange=async e=>{
  const f=e.target.files?.[0];if(!f)return;
  if(f.size>25*1024*1024){info('File lebih besar dari 25 MiB.');return;}
  info('');view('progressPanel');$('filenameInfo').textContent=f.name;
  const form=new FormData();form.append('file',f);
  try{const out=await json('/api/docs/upload',{method:'POST',body:form});S.docId=out.doc_id;
    $('phaseText').textContent='Dokumen masuk antrean.';poll();}catch(e){info(`Gagal unggah: ${e.message}`);view('uploadPanel');}
};
async function poll(){
  stopPolling(); if(!S.docId) return;
  try{const s=await json(`/api/docs/${S.docId}/status`);S.status=s;
    $('phaseText').textContent=`${s.stage} (${s.progress}%)`;$('progressBar').style.width=s.progress+'%';
    if(s.status==='ready' && !$('reviewPanel').hidden){
      if(s.stage==='verification_failed')info('Verifikasi hasil redaksi tidak lolos. Periksa kembali keputusan temuan. Tidak ada file yang dapat diunduh.');
      else if(s.stage==='redaction_failed')info('Proses redaksi gagal. Tinjau ulang atau unggah dokumen kembali.');
      return;
    }
    if(s.status==='ready'){
      await showReview();
      if(s.stage==='verification_failed') info('Verifikasi redaksi tidak lolos. Periksa ulang keputusan redaksi, khususnya PII identik yang diberi keputusan berbeda. Tidak ada file yang boleh diunduh.');
      if(s.stage==='redaction_failed') info('Redaksi gagal secara teknis. Data asli tidak dikirim sebagai hasil.');
      return;
    }
    if(s.status==='completed'){view('completePanel');return;}
    if(s.status==='failed'){info('Proses analisis gagal. Hapus dokumen dan unggah kembali.');return;}
    S.pollTimer=setTimeout(poll,2200);
  }catch(e){info(`Tidak dapat memeriksa proses: ${e.message}`);S.pollTimer=setTimeout(poll,5000);}
}
function renderCategories(){
 $('categoryList').innerHTML=S.categories.map(c=>`<label class="categoryItem"><input type="checkbox" data-cat="${esc(c.id)}" ${S.included.has(c.id)?'checked':''}><span>${esc(c.name)}</span></label>`).join('');
 $('manualCategory').innerHTML=S.categories.map(c=>`<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
 $('categoryList').querySelectorAll('input').forEach(input=>input.onchange=async()=>{
  if(input.checked)S.included.add(input.dataset.cat);else S.included.delete(input.dataset.cat);
  renderEntities();renderOverlays();await saveReview({included:[...S.included]});
 });
}
async function showReview(){
 const m=await json(`/api/docs/${S.docId}/meta`);S.meta=m;S.ents=m.entities;S.revision=m.revision;S.included=new Set(m.included);
 renderCategories();renderEntities();$('docTitle').textContent='Pratinjau dokumen';$('pageCount').textContent=m.total_pages?`${m.total_pages} halaman`:'Teks dokumen';
 $('pagesHost').replaceChildren();S.nextPage=0;S.focusId=null;view('reviewPanel');
 if(m.preview_kind==='pages'){
   await loadNextPages();
   S.observer=new IntersectionObserver(entries=>{if(entries.some(x=>x.isIntersecting))loadNextPages().catch(e=>info(e.message));}, {rootMargin:'700px'});
   S.observer.observe($('lazySentinel'));
 }else{await loadTextPreview();}
}
function renderEntities(){
 const q=$('search').value.trim().toLowerCase();const list=S.ents.filter(e=>S.included.has(e.category)&&(!q||e.text.toLowerCase().includes(q)||e.category.toLowerCase().includes(q)));
 $('entityCount').textContent=`(${list.length})`;
 $('entityList').innerHTML=list.length?list.map(e=>`<div class="entityRow ${e.status==='rejected'?'rejected':''}" data-id="${esc(e.id)}">
 <button type="button" data-toggle="${esc(e.id)}">${e.status==='rejected'?'Biarkan':'Redaksi'}</button><b>${esc(e.text)}</b>
 <span>${esc(e.category)} | ${esc(e.location)} | ${esc(e.source)}</span></div>`).join(''):'<div class="entityRow">Tidak ada temuan pada filter ini.</div>';
 $('entityList').querySelectorAll('[data-toggle]').forEach(btn=>btn.onclick=ev=>{ev.stopPropagation();toggleEntity(btn.dataset.toggle);});
 $('entityList').querySelectorAll('[data-id]').forEach(row=>row.onclick=()=>focusEntity(row.dataset.id));
}
async function focusEntity(id){S.focusId=id;const ent=S.ents.find(e=>e.id===id);
 if(ent&&S.meta?.preview_kind==='pages'){
   while(S.nextPage<=ent.page&&S.nextPage<S.meta.total_pages){
     try{await loadNextPages();}catch(e){info(e.message);break;}
   }
 }
 renderOverlays();
 const rect=$('pagesHost').querySelector(`[data-highlight="${CSS.escape(id)}"]`);
 (rect||$('pagesHost').querySelector(`.page[data-page="${ent?.page}"]`))?.scrollIntoView({behavior:'smooth',block:'center'});
}
function renderOverlays(){
 document.querySelectorAll('#pagesHost .hl').forEach(x=>x.remove());
 if(!S.meta||S.meta.preview_kind!=='pages')return;
 for(const e of S.ents){if(!S.included.has(e.category))continue;
   const page=$('pagesHost').querySelector(`.page[data-page="${e.page}"]`); if(!page)continue;
   const dim=S.meta.page_dims[e.page]; if(!dim)continue;
   for(const r of e.rects||[]){if(r.length!==4||!r.every(Number.isFinite))continue;
    const hl=document.createElement('div');hl.className='hl'+(e.status==='rejected'?' rejected':'')+(S.focusId===e.id?' focus':'');
    hl.dataset.highlight=e.id;hl.title=`${e.category}: ${e.text}`;
    const norm=(x,max)=>Math.max(0,Math.min(100,x/max*100));
    hl.style.left=norm(r[0],dim.width)+'%';hl.style.top=norm(r[1],dim.height)+'%';
    hl.style.width=Math.max(0,norm(r[2],dim.width)-norm(r[0],dim.width))+'%';
    hl.style.height=Math.max(0,norm(r[3],dim.height)-norm(r[1],dim.height))+'%';
    hl.onclick=()=>toggleEntity(e.id);page.append(hl);
   }
 }
}
async function loadNextPages(){
 if(S.loading||!S.docId||!S.meta||S.nextPage>=S.meta.total_pages)return;
 S.loading=true;
 try{const out=await json(`/api/docs/${S.docId}/pages?start=${S.nextPage}&limit=${S.pageSize}`);
  for(const item of out.pages){
   const page=document.createElement('section');page.className='page';page.dataset.page=item.page;
   const tag=document.createElement('span');tag.className='pageTag';tag.textContent=`Halaman ${item.page+1}`;
   const img=document.createElement('img');img.alt=`Halaman ${item.page+1}`;img.loading='lazy';img.decoding='async';img.src=item.url;
   img.onload=()=>{page.classList.add('loaded');renderOverlays();};
   page.append(tag,img);$('pagesHost').append(page);
  }
  S.nextPage=out.end;
  $('lazySentinel').textContent=S.nextPage<out.total_pages?'Gulir ke bawah untuk halaman berikutnya.':'Seluruh halaman sudah tersedia.';
 }finally{S.loading=false;}
}
async function loadTextPreview(){
 const data=await json(`/api/docs/${S.docId}/text-preview?offset=0&limit=12000`);
 const pane=document.createElement('div');pane.className='previewText';pane.id='previewText';
 $('pagesHost').append(pane);renderText(data.text,0);
 if(data.total_chars>12000) $('lazySentinel').textContent='Pratinjau teks dibatasi 12.000 karakter; seluruh dokumen tetap diproses.';
}
function renderText(text,offset){
 // Gunakan offset asli sehingga sorotan cocok dengan indeks entitas.
 const spans=S.ents.filter(e=>S.included.has(e.category)&&e.start>=offset&&e.end<=offset+text.length).sort((a,b)=>a.start-b.start);
 let html='',pos=0;
 for(const e of spans){const a=e.start-offset,b=e.end-offset;if(a<pos)continue;
  html+=esc(text.slice(pos,a))+`<mark data-id="${esc(e.id)}" class="${e.status==='rejected'?'rejected':''}">${esc(text.slice(a,b))}</mark>`;pos=b;
 }
 $('previewText').innerHTML=html+esc(text.slice(pos));
 $('previewText').querySelectorAll('mark').forEach(x=>x.onclick=()=>toggleEntity(x.dataset.id));
}
async function saveReview(data){
 if(!S.docId)return;
 try{const updated=await json(`/api/docs/${S.docId}/review`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({...data,revision:S.revision})});
  S.revision=updated.revision;S.ents=updated.entities;S.included=new Set(updated.included);renderCategories();renderEntities();renderOverlays();
  if($('previewText')){const data2=await json(`/api/docs/${S.docId}/text-preview?offset=0&limit=12000`);renderText(data2.text,0);}
  return updated;
 }catch(e){info('Keputusan tidak tersimpan: '+e.message);throw e;}
}
async function toggleEntity(id){
 const ent=S.ents.find(x=>x.id===id);if(!ent)return;
 try{await saveReview({decisions:{[id]:ent.status==='rejected'?'accepted':'rejected'}});}
 catch(e){}
}
$('search').oninput=renderEntities;
$('manualForm').onsubmit=async ev=>{
 ev.preventDefault();const text=$('manualText').value.trim();const category=$('manualCategory').value;
 try{const data={manual:[{text,category}]};
   if(!S.included.has(category)) data.included=[...S.included,category];
   const out=await saveReview(data);info(`${out.added} temuan manual ditambahkan.`,true);$('manualText').value='';}
 catch(e){}
};
$('redactButton').onclick=async()=>{
 const btn=$('redactButton');btn.disabled=true;info('');
 try{await json(`/api/docs/${S.docId}/redact`,{method:'POST'});view('progressPanel');$('phaseText').textContent='Redaksi akhir masuk antrean.';poll();}
 catch(e){info(e.message);}finally{btn.disabled=false;}
};
async function deleteCurrent(){
 if(!S.docId)return reset();
 try{const out=await json(`/api/docs/${S.docId}`,{method:'DELETE'});
  reset();info(out.deleted?'Dokumen telah dihapus.':'Permintaan penghapusan diterima dan akan diselesaikan setelah pemrosesan berhenti.',true);
 }catch(e){info(e.message);}
}
$('deleteButton').onclick=deleteCurrent;$('cancelProcessing').onclick=deleteCurrent;
$('downloadButton').onclick=async()=>{
 const button=$('downloadButton');button.disabled=true;
 try{
  const response=await request(`/api/docs/${S.docId}/download`);
  const verification=JSON.parse(response.headers.get('X-PII-Verification')||'null');
  if(!verification?.passed||verification.leak_count!==0||verification.ctrl_f_hits!==0)throw Error('Verifikasi akhir tidak valid.');
  const disposition=response.headers.get('Content-Disposition')||'';
  const filename=disposition.match(/filename="([^"]+)"/)?.[1]||'dokumen_redaksi';
  const blob=await response.blob();const url=URL.createObjectURL(blob);
  const link=document.createElement('a');link.href=url;link.download=filename;document.body.append(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),60000);reset();info(`Unduhan dikirim. ${verification.redacted} entitas diredaksi dan verifikasi lulus.`,true);
 }catch(e){info('Gagal mengunduh: '+e.message);}finally{button.disabled=false;}
};
boot();
