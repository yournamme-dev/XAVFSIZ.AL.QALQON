import * as I from 'lucide-react';
import {useLocale,t} from '../lib/i18n';

const SOURCES={
  credentials:['CISA — Avoid Phishing Scams','https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf'],
  otp:['CISA — Avoid Phishing Scams','https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf'],
  urgency:['CISA — Avoid Phishing Scams','https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf'],
  embedded_urls:['CISA — Avoid Phishing Scams','https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf'],
  off_platform:['CISA — Avoid Phishing Scams','https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf'],
  social_engineering:['CISA — Avoid Phishing Scams','https://www.cisa.gov/sites/default/files/2024-09/Secure-Our-World-Phishing-Tip-Sheet.pdf'],
  content_security_policy:['MDN — Content-Security-Policy','https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy'],
  'content-security-policy':['MDN — Content-Security-Policy','https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy'],
  strict_transport_security:['MDN — Strict-Transport-Security','https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security'],
  'x-frame-options':['MDN — X-Frame-Options','https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options'],
};

const GUIDANCE={
  urgency:['Shoshiltirish foydalanuvchini tekshirmasdan harakat qilishga undashi mumkin.','Shoshilinch talabni mustaqil rasmiy kanal orqali tekshiring.'],
  credentials:['Login yoki parol so‘rash maxfiy hisob ma’lumotlarini oshkor qilish xavfini bildiradi.','Login, parol yoki maxfiy ma’lumotni xabar orqali yubormang.'],
  otp:['OTP yoki tasdiqlash kodi so‘ralmoqda; bu autentifikatsiya jarayonidan foydalanishga urinish bo‘lishi mumkin.','OTP/tasdiqlash kodini hech kimga bermang.'],
  social_engineering:['Ishonch, bosim yoki vakolat taassuroti orqali amal qildirishga urinish aniqlangan.','Yuboruvchini mustaqil rasmiy kanal orqali tasdiqlang.'],
  embedded_urls:['Xabarda URL borligi qayd etildi; URL mavjudligi o‘z-o‘zidan phishing ekanini tasdiqlamaydi.','Havolani bosishdan oldin URL Scanner orqali alohida tekshiring.'],
  shortener:['Qisqartirilgan URL haqiqiy manzilni yashirishi mumkin.','Havolani ochishdan oldin haqiqiy manzilini tekshiring.'],
  idn:['Punycode/IDN yozuvi o‘xshash Unicode belgilaridan foydalanishi mumkin.','Domen yozilishini tekshiring va rasmiy manzilni qo‘lda kiriting.'],
  brand_lure:['Brend nomidan boshqa domen bilan foydalanish taqlid qilishga urinishi mumkin.','Brendning rasmiy domenini mustaqil topib solishtiring.'],
  double_extension:['Ikki kengaytmali nom haqiqiy fayl turini yashirishi mumkin.','Faylni ishga tushirmang; haqiqiy kengaytmasini tekshiring.'],
  extension:['Xavfli yoki bajariluvchi kengaytma fayl ishga tushirilganda zararli amal bajarishi mumkin.','Faylni ochmang va manbasini mustaqil tekshiring.'],
  'content-security-policy':['CSP aniqlanmadi; resurs yuklanishini cheklovchi himoya qatlami tasdiqlanmadi.','Administrator CSP siyosatini sozlashi kerak.'],
  strict_transport_security:['HSTS aniqlanmadi; HTTPSga majburlash siyosati tasdiqlanmadi.','Administrator HSTS siyosatini sozlashi kerak.'],
  'x-frame-options':['X-Frame-Options aniqlanmadi; frame ichida ko‘rsatishni cheklash tasdiqlanmadi.','Administrator X-Frame-Options yoki CSP frame-ancestors siyosatini sozlashi kerak.'],
};

export function mapApiResultEnhanced(data,page){
  const levelMap={low:'PAST',medium:'O‘RTA',high:'YUQORI',critical:'KRITIK'};
  const evidence=data.evidence||[];
  const localUrl=['Havola tekshiruvi','Web-resurs xavfsizligi','Veb-sayt xavfsizligi','SSL / TLS','Security Headers','DNS xavfsizligi'].includes(page);
  const sources=[];
  evidence.forEach(item=>{const source=SOURCES[item.key];if(source&&!sources.some(x=>x[1]===source[1]))sources.push(source)});
  return {
    scanner:data.scanner,
    target:data.normalized_target,
    normalized_target:data.normalized_target,
    risk_score:data.risk.score,
    risk_level:data.risk.level,
    confidence:data.risk.confidence,
    score:data.risk.score,
    displayScore:data.risk.score,
    level:levelMap[data.risk.level]||String(data.risk.level).toUpperCase(),
    capability:localUrl?'LOKAL API · TARMOQ/REPUTATSIYA TEKSHIRILMAGAN':'REAL API',
    title:`${page} · real API tahlili`,
    evidence,
    signals:evidence.map(x=>[x.status==='ok'?'good':(['warning','danger'].includes(x.status)?'warn':'wait'),`${x.label}: ${x.detail}`]),
    recommendations:data.recommendations||[],
    limitations:data.limitations||[],
    sources,
    limited:localUrl,
    scanId:data.scan_id,
  };
}

export function EnhancedResult({status,page,text,file,onExplain,onChat,result}){
  const locale=useLocale();
  const local=(key)=>t(key,{},locale);
  const capability=locale==='en'?'REAL API':locale==='ru'?'РЕАЛЬНЫЙ API':'REAL API';
  if(status==='idle')return <div className="emptyState"><I.ScanSearch/><h3>{locale==='en'?'Result will appear here':locale==='ru'?'Здесь появится результат':'Natija shu yerda chiqadi'}</h3><p>{locale==='en'?'Run a scan to see the risk score, evidence and recommendations.':locale==='ru'?'Запустите проверку, чтобы увидеть оценку риска, признаки и рекомендации.':'Tekshiruvni boshlaganingizdan keyin Risk Score, dalillar va tavsiyalar ko‘rsatiladi.'}</p></div>;
  if(status==='loading')return <div className="emptyState"><I.LoaderCircle className="spin"/><h3>{local('common.scanning')}</h3><p>{locale==='en'?'The result is being prepared from the scanner evidence.':locale==='ru'?'Результат формируется на основе признаков сканера.':'Natija scanner dalillari asosida tayyorlanmoqda.'}</p></div>;
  const r=result;
  const risky=(r?.evidence||[]).filter(x=>['warning','danger'].includes(x.status));
  const guidance=risky.map(x=>({item:x,info:GUIDANCE[x.key]})).filter(x=>x.info);
  return <div className="evidenceResult enhancedResult">
    <div className="riskTop"><div className="riskGauge"><strong>{r?.displayScore===null?'—':r?.score}</strong><small>{r?.displayScore===null?'STATIK':'/100'}</small></div><div><span className="demoPill">{r?.capability||capability} · {r?.level}</span><h3>{r?.title}</h3><p className="targetLine">{r?.target||'—'}</p><small>{local('result.confidence')}: {r?.confidence ?? '—'}%</small></div></div>
    <section className="resultSection"><h3>1. {local('result.evidence')}</h3>{(r?.evidence||[]).map((x,i)=><div className="evidenceCard" key={`${x.key}-${i}`}><div><b>{x.label||x.key}</b><span className={`statusTag ${x.status}`}>{x.status}</span></div><p>{x.detail}</p><small>Weight: {x.weight||0}</small></div>)}</section>
    <section className="resultSection"><h3>2. {local('result.whyDangerous')}</h3>{guidance.length?guidance.map(({item,info},i)=><div className="reasonCard" key={`${item.key}-${i}`}><b>{item.label||item.key}</b><p>{info[0]}</p></div>):<p className="mutedResult">{local('result.noRisk')}</p>}</section>
    <section className="resultSection"><h3>3. {local('result.whatToDo')}</h3><ul>{(guidance.length?guidance.map(x=>x.info[1]):r?.recommendations||[]).map((x,i)=><li key={i}>{x}</li>)}</ul></section>
    <section className="resultSection"><h3>4. {local('result.sources')}</h3>{r?.sources?.length?r.sources.map(([title,url])=><a className="sourceLink" key={url} href={url} target="_blank" rel="noopener noreferrer">{title}</a>):<p className="mutedResult">{local('result.noSource')}</p>}</section>
    <section className="resultSection"><h3>5. {local('result.limitations')}</h3><ul>{(r?.limitations||[]).map((x,i)=><li key={i}>{x}</li>)}</ul></section>
    <button className="secondary explainBtn" onClick={()=>onExplain(r)}><I.BrainCircuit/> {locale==='en'?'Explain with AI assistant':locale==='ru'?'Объяснить с помощью AI':'AI yordamchida umumlashtirish'}</button>
    {onChat&&<button className="secondary explainBtn" onClick={()=>onChat(r)}><I.MessageCircle/> {locale==='en'?'Ask the AI assistant':locale==='ru'?'Задать вопрос AI-помощнику':'AI yordamchida savol berish'}</button>}
    <small className="demoWarning"><I.Info/> {locale==='en'?'No complete safety guarantee is provided.':locale==='ru'?'Полная гарантия безопасности не предоставляется.':'Ma’lum xavf belgilarining bir qismi aniqlanmadi. Bu obyekt to‘liq xavfsiz ekanini kafolatlamaydi.'}</small>
  </div>;
}
