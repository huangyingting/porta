(()=>{
  const root=document.getElementById('client-setup');
  if(!root)return;
  const server=document.getElementById('setup-server'),token=document.getElementById('setup-token'),setup=document.getElementById('setup-uri'),reveal=document.getElementById('setup-reveal-token'),status=document.getElementById('setup-status');
  let active=true;
  async function copy(field,label){
    if(!active||!field.value)return;
    try{await navigator.clipboard.writeText(field.value);if(active)status.textContent=label+' copied. Keep your credentials private.'}
    catch{if(active){if(field===setup){setup.type='text';setup.readOnly=true;setup.style.marginTop='8px';setup.select();status.textContent='Select and copy the setup URI above.';return}if(field===token){token.type='text';reveal.textContent='Hide token';reveal.setAttribute('aria-pressed','true')}field.select();status.textContent='Select and copy the '+label.toLowerCase()+' above.'}}
  }
  document.getElementById('setup-copy-server').addEventListener('click',()=>copy(server,'Server'));
  document.getElementById('setup-copy-token').addEventListener('click',()=>copy(token,'Token'));
  if(setup)document.getElementById('setup-copy-uri').addEventListener('click',()=>copy(setup,'Setup'));
  reveal.addEventListener('click',()=>{if(!active)return;const visible=token.type==='password';token.type=visible?'text':'password';reveal.textContent=visible?'Hide token':'Reveal token';reveal.setAttribute('aria-pressed',String(visible))});
  addEventListener('pagehide',()=>{
    active=false;
    for(const field of [server,token,setup].filter(Boolean)){field.value='';field.defaultValue='';field.removeAttribute('value')}
    token.type='password';reveal.textContent='Reveal token';reveal.setAttribute('aria-pressed','false');
    const qr=document.getElementById('setup-qr');if(qr){qr.removeAttribute('src');qr.hidden=true}
    root.querySelectorAll('button').forEach(button=>button.disabled=true);
    status.textContent='';
  });
  addEventListener('pageshow',event=>{if(event.persisted)location.reload()});

  const acctSection=document.getElementById('client-account');
  if(!acctSection)return;
  const acctMeta=document.getElementById('account-meta'),quotaWrap=document.getElementById('account-quota-wrap'),quotaFill=document.getElementById('account-quota-fill'),devList=document.getElementById('account-devices'),acctStatus=document.getElementById('account-status'),confirmDlg=document.getElementById('portal-confirm-dialog'),confirmMsg=document.getElementById('portal-confirm-message'),confirmCancel=document.getElementById('portal-confirm-cancel'),confirmOk=document.getElementById('portal-confirm-ok');
  function fmtBytes(n){if(!n||n<=0)return'0 B';const u=['B','KB','MB','GB','TB'];let v=Number(n),i=0;while(v>=1024&&i<u.length-1){v/=1024;i++}return(v>=10?v.toFixed(1):v.toFixed(2))+' '+u[i]}
  function askForget(label){return new Promise(resolve=>{if(!confirmDlg||typeof confirmDlg.showModal!=='function'){resolve(false);return}confirmMsg.textContent='Remove "'+label+'" from your account? Active sessions for this device will disconnect immediately.';const cleanup=val=>{confirmCancel.removeEventListener('click',onCancel);confirmOk.removeEventListener('click',onOk);confirmDlg.removeEventListener('cancel',onCancel);if(confirmDlg.open)confirmDlg.close();resolve(val)};const onCancel=()=>cleanup(false);const onOk=()=>cleanup(true);confirmCancel.addEventListener('click',onCancel);confirmOk.addEventListener('click',onOk);confirmDlg.addEventListener('cancel',onCancel);confirmDlg.showModal()})}
  async function loadAccount(){
    try{
      const resp=await fetch('/portal/api/account',{credentials:'same-origin',cache:'no-store'});
      if(!resp.ok)return;
      const acct=await resp.json();
      if(!active)return;
      acctSection.hidden=false;
      acctMeta.textContent='';
      const addPill=txt=>{const s=document.createElement('span');s.className='acct-pill';s.textContent=txt;acctMeta.appendChild(s)};
      addPill('Devices: '+acct.device_count+' / '+acct.max_devices);
      if(acct.monthly_quota_bytes){const used=acct.quota_used_bytes||0;const pct=Math.min(100,Math.round(used*100/acct.monthly_quota_bytes));addPill('Monthly quota: '+fmtBytes(used)+' / '+fmtBytes(acct.monthly_quota_bytes)+' ('+pct+'%)');quotaWrap.hidden=false;quotaFill.style.width=pct+'%'}else{quotaWrap.hidden=true}
      if(acct.expires_at){addPill('Expires: '+String(acct.expires_at).slice(0,10))}
      if(acct.rate_limit_kbps){addPill('Speed cap: '+(acct.rate_limit_kbps/1000)+' Mbit/s')}
      devList.textContent='';
      const devices=Array.isArray(acct.devices)?acct.devices:[];
      if(!devices.length){const empty=document.createElement('div');empty.className='dev-sub';empty.textContent='No devices enrolled yet.';devList.appendChild(empty);return}
      for(const d of devices){
        const row=document.createElement('div');row.className='dev-row';
        const info=document.createElement('div');info.className='dev-info';
        const title=document.createElement('div');title.className='dev-name';title.textContent=(d.name||d.id)+(d.active_sessions?' · Online':'');
        const sub=document.createElement('div');sub.className='dev-sub';sub.textContent=d.id+' · ↑ '+fmtBytes(d.bytes_uploaded)+' · ↓ '+fmtBytes(d.bytes_downloaded);
        info.appendChild(title);info.appendChild(sub);row.appendChild(info);
        const canForget=acct.can_forget_devices!==undefined?Boolean(acct.can_forget_devices):!acct.read_only;
        if(canForget){
          const btn=document.createElement('button');btn.type='button';btn.className='dev-forget';btn.textContent='Forget';
          btn.addEventListener('click',async()=>{
            const ok=await askForget(d.name||d.id);
            if(!ok||!active)return;
            btn.disabled=true;
            try{
              const del=await fetch('/portal/api/devices/'+encodeURIComponent(d.id),{method:'DELETE',credentials:'same-origin'});
              const payload=await del.json().catch(()=>({}));
              if(!del.ok){acctStatus.textContent=payload.error||'Could not remove device.';btn.disabled=false;return}
              acctStatus.textContent='Device removed.';
              await loadAccount();
            }catch{acctStatus.textContent='Could not reach gateway.';btn.disabled=false}
          });
          row.appendChild(btn);
        }
        devList.appendChild(row);
      }
    }catch{}
  }
  loadAccount();
})();