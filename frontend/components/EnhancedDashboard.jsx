import {useEffect,useState} from 'react';
import * as I from 'lucide-react';
import {getScanHistory} from '../lib/api';
import {useLocale,t} from '../lib/i18n';

const SCANNERS=[
  ['url','scanner.url.short','Havola tekshiruvi'],
  ['message','scanner.message.short','Xabar tekshiruvi'],
  ['email','scanner.email.short','Email tekshiruvi'],
  ['file','scanner.file.short','Fayl tekshiruvi'],
  ['web-resource','scanner.web.short','Web-resurs xavfsizligi'],
];
const LEVELS=['low','medium','high','critical'];
const scannerKey=value=>{const key=String(value||'').trim().toLowerCase().replace(/[_\s]+/g,'-');return ({web:'web-resource','web-resource':'web-resource',url:'url',message:'message',email:'email',file:'file'}[key]||key)};
const normalizeLevel=value=>String(value||'').trim().toLowerCase();

export function EnhancedDashboard({setPage}){
  const locale=useLocale();
  const [rows,setRows]=useState([]);
  useEffect(()=>{let active=true;getScanHistory(100).then(data=>{if(active)setRows(Array.isArray(data)?data:[])}).catch(()=>{if(active)setRows([])});return()=>{active=false}},[]);
  const validRows=rows.filter(row=>LEVELS.includes(normalizeLevel(row.risk_level)));
  const risk=Object.fromEntries(LEVELS.map(level=>[level,0]));
  const scanners=Object.fromEntries(SCANNERS.map(([key])=>[key,0]));
  validRows.forEach(row=>{risk[normalizeLevel(row.risk_level)]++;const scanner=scannerKey(row.scanner);if(scanner in scanners)scanners[scanner]++});
  const total=validRows.length;
  const average=total?Math.round(validRows.reduce((sum,row)=>sum+Number(row.risk_score||0),0)/total):0;
  const local=key=>t(key,{},locale);
  const scannerLabel=key=>local(`scanner.${key==='web-resource'?'web':key}.short`);
  const destination=key=>key==='web-resource'?'Web-resurs xavfsizligi':SCANNERS.find(([id])=>id===key)?.[2]||'Bosh sahifa';
  const localeDate=locale==='ru'?'ru-RU':locale==='en'?'en-US':locale==='fr'?'fr-FR':locale==='de'?'de-DE':locale==='ar'?'ar-SA':locale==='zh'?'zh-CN':'uz-UZ';
  return <div data-dashboard-version="history-backed">
    <section key={`stats-${total}`} className="stats">
      <Stat title={local('dashboard.averageRisk')} n={String(average)} sub={total?'/ 100':local('history.empty')}/>
      <Stat title={local('dashboard.highFindings')} n={String(risk.high+risk.critical)} sub={total?local('dashboard.savedScans'):local('history.empty')}/>
      <Stat title={local('dashboard.totalScans')} n={String(total)} sub={total?local('dashboard.currentHistory'):local('history.empty')}/>
      <Stat title={local('dashboard.criticalFindings')} n={String(risk.critical)} sub={total?local('dashboard.savedScans'):local('history.empty')}/>
    </section>
    <section className="dashgrid">
      <div className="panel quick">
        <div className="tabs"><button className="tabOn">{local('dashboard.quickScan')}</button>{SCANNERS.map(([key,,fallback])=><button key={key} onClick={()=>setPage(destination(key))}>{scannerLabel(key)||fallback}</button>)}</div>
        <h2>{local('dashboard.choose')}</h2><p>{local('dashboard.chooseDesc')}</p>
        <div className="cards">{SCANNERS.map(([key,,fallback])=><button className="panel feature" key={key} onClick={()=>setPage(destination(key))}><I.ScanSearch/><span><b>{scannerLabel(key)||fallback}</b><small>{local('dashboard.useScanner')}</small></span></button>)}</div>
      </div>
      <div className="panel activity"><h3>{local('dashboard.recentActivity')} <a onClick={()=>setPage('Tekshiruvlar tarixi')}>{local('dashboard.viewAll')}</a></h3>
        {validRows.slice(0,5).map(row=><div className="act" key={row.id}><I.ShieldCheck/><span><b>{scannerLabel(scannerKey(row.scanner))}</b><small>{row.target}</small></span><em>{local(`risk.${normalizeLevel(row.risk_level)}`)}</em><small>{new Date(row.created_at).toLocaleString(localeDate)}</small></div>)}
        {!validRows.length&&<div className="emptyCell">{local('dashboard.noRealHistory')}</div>}
      </div>
    </section>
    <section key={`summary-${total}`} className="bottom">
      <div className="panel chart"><h3>{local('dashboard.riskStats')}</h3>{total?LEVELS.filter(level=>risk[level]>0).map(level=><div className="lines" key={level}>{local(`risk.${level}`)}: {risk[level]} ({Math.round(risk[level]*100/total)}%)</div>):<div className="emptyCell">{local('history.empty')}</div>}</div>
      <div className="panel chart"><h3>{local('dashboard.scannerStats')}</h3>{SCANNERS.map(([key])=><div className="lines" key={key}>{scannerLabel(key)}: {scanners[key]}</div>)}</div>
      <div className="panel donut"><h3>{local('dashboard.riskCategories')}</h3><div className="ring">{total}<small>{local('dashboard.total')}</small></div><p>{local('risk.low')} {risk.low} · {local('risk.medium')} {risk.medium}<br/>{local('risk.high')} {risk.high} · {local('risk.critical')} {risk.critical}</p></div>
    </section>
  </div>;
}
function Stat({title,n,sub}){return <div className="stat"><small>{title}</small><strong>{n}</strong><span>{sub}</span></div>}
