const metadata = {
  'Havola tekshiruvi': ['Havola tekshiruvi', 'URL, HTTPS, redirect va phishing signallarini tahlil qilish.'],
  'Xabar tekshiruvi': ['Xabar tekshiruvi', 'Telegram, SMS yoki shubhali xabar matnini tahlil qilish.'],
  'Email tekshiruvi': ['Email tekshiruvi', 'Yuboruvchi, mavzu, headerlar, body va attachment signallarini tahlil qilish.'],
  'Fayl tekshiruvi': ['Fayl tekshiruvi', 'Fayl turi, hajmi, hash va mavjud xavfsizlik signallarini tahlil qilish.'],
  'Web-sayt xavfsizligi': ['Web-resurs xavfsizligi', 'Web-resurs, TLS/network va xavfsizlik signallarini passiv tekshirish.'],
  'Veb-sayt xavfsizligi': ['Web-resurs xavfsizligi', 'Web-resurs, TLS/network va xavfsizlik signallarini passiv tekshirish.'],
  'AI xavfsizlik yordamchisi': ['AI yordamchi', 'Mavjud tekshiruv natijalarini evidence asosida tushuntirish.'],
  'Tekshiruvlar tarixi': ['Tekshiruvlar tarixi', 'Saqlangan tekshiruv natijalarini qayta ko‘rish.'],
  'Xavfsizlik statistikasi': ['Xavfsizlik statistikasi', 'Real tekshiruvlar asosidagi risk va scanner statistikasi.'],
  'Xavfsizlik qo‘llanmalari': ['Xavfsizlik qo‘llanmalari', 'Kiberxavflardan himoyalanish bo‘yicha amaliy ma’lumotlar.'],
  'Xavfsizlik testi': ['Xavfsizlik testi', 'Kiberxavfsizlik bo‘yicha bilimlarni tekshirish.'],
  Umumiy: ['Umumiy', 'Til va interfeys ko‘rinishi sozlamalari.'],
};

function installPageMetadataGuard() {
  if (typeof window === 'undefined' || window.__xqPageMetadataGuard) return;
  window.__xqPageMetadataGuard = true;
  const apply = () => {
    const module = document.querySelector('.module');
    const heading = module?.querySelector('.moduleHead h1');
    const key = module?.dataset.page;
    const item = metadata[key];
    if (!item || !heading) return;
    if (heading.textContent !== item[0]) heading.textContent = item[0];
    const subtitle = document.querySelector('.moduleHead p');
    if (subtitle && subtitle.textContent !== item[1]) subtitle.textContent = item[1];

    const historyTitle = item[0] === 'Tekshiruvlar tarixi';
    if (historyTitle) window.sessionStorage.setItem('xq-last-page', 'Tekshiruvlar tarixi');
  };
  const observer = new MutationObserver(apply);
  observer.observe(document.body, {childList: true, subtree: true});
  apply();

  const syncHistoryCount = () => {
    const count = document.querySelector('.filterRow span');
    const table = document.querySelector('.filterRow')?.nextElementSibling?.querySelector('tbody');
    if (!count || !table) return;
    const rows = [...table.querySelectorAll('tr')].filter((row) => !row.querySelector('.emptyCell')).length;
    const value = `${rows} ta`;
    if (count.textContent !== value) count.textContent = value;
  };
  const historyObserver = new MutationObserver(syncHistoryCount);
  historyObserver.observe(document.body, {childList: true, subtree: true});
  syncHistoryCount();
  window.setInterval(syncHistoryCount, 250);

  const installHistoryReset = () => {
    const row = document.querySelector('.filterRow');
    if (!row || row.querySelector('[data-xq-history-reset]')) return;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'secondary';
    button.dataset.xqHistoryReset = 'true';
    button.textContent = 'Tozalash';
    button.addEventListener('click', () => {
      row.querySelectorAll('input').forEach((input) => {
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
        setter?.call(input, '');
        input.dispatchEvent(new Event('input', {bubbles: true}));
        input.dispatchEvent(new Event('change', {bubbles: true}));
      });
      row.querySelectorAll('select').forEach((select) => {
        const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
        setter?.call(select, '');
        select.dispatchEvent(new Event('change', {bubbles: true}));
      });
    });
    row.appendChild(button);
  };
  window.setInterval(installHistoryReset, 250);
  installHistoryReset();

  const restoreHistory = () => {
    const navigationType = window.performance.getEntriesByType('navigation')[0]?.type;
    if (navigationType !== 'reload' || window.sessionStorage.getItem('xq-last-page') !== 'Tekshiruvlar tarixi') return;
    if (document.querySelector('.moduleHead h1')?.textContent?.trim() === 'Tekshiruvlar tarixi') return;
    const reports = [...document.querySelectorAll('nav button.nav')].find((button) => button.textContent.trim() === 'Hisobotlar');
    if (!reports) return;
    reports.click();
    window.setTimeout(() => {
      const history = [...document.querySelectorAll('nav button.sub')].find((button) => button.textContent.trim() === 'Tekshiruvlar tarixi');
      history?.click();
    }, 0);
  };
  window.setTimeout(restoreHistory, 0);
}

installPageMetadataGuard();
