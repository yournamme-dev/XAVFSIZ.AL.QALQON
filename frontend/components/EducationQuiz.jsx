'use client';

import {useState} from 'react';
import * as I from 'lucide-react';
import {useLocale,t} from '../lib/i18n';

const quizData={
  uz:[
    ['Parol so‘ralsa nima qilish kerak?',['Yuborish','Rasmiy kanal orqali tekshirish','Havolani ochish'],1,'Parolni xabar orqali yubormang.'],
    ['OTP kodini kimga berish mumkin?',['Hech kimga','Xabar yuborgan kishiga','Do‘stga'],0,'OTP maxfiy autentifikatsiya ma’lumotidir.'],
    ['HTTPS nimani bildiradi?',['100% xavfsizlikni','Shifrlangan ulanishni','Fayl zararsizligini'],1,'HTTPS transportni himoya qiladi, sayt halolligini kafolatlamaydi.'],
    ['Shubhali URLni qanday tekshirasiz?',['Darhol bosasiz','URL Scanner orqali','Parol kiritasiz'],1,'Havolani ochishdan oldin tekshiring.'],
    ['Qaysi biri shoshiltirish?',['Yig‘ilish ertaga','Hisobingiz 10 daqiqada yopiladi','Rahmat xabari'],1,'Tahdid va qisqa muddat tekshirmasdan amal qildirishga undaydi.'],
    ['Noma’lum fayl bilan nima qilasiz?',['Ishga tushirasiz','Avval statik tekshirasiz','Tarqatasiz'],1,'Fayl turi, hash va signallarini ko‘ring; ochmang.'],
    ['Emailda qaysi qismlar muhim?',['Faqat rangi','Sender, subject, header, body','Faqat imzo'],1,'Email bir nechta signal asosida baholanadi.'],
    ['Soxta mukofot belgisi qaysi?',['Oldindan to‘lov so‘rashi','Oddiy tabrik','Bo‘sh xabar'],0,'Mukofot va’dasi bilan pul yoki maxfiy ma’lumot so‘rash xavfli.'],
    ['Web-resurs qachon tekshiriladi?',['Ruxsatsiz agressiv scan','Ruxsat berilgan passiv scan','Parolni aylanib o‘tib'],1,'Faqat o‘zingizga tegishli yoki ruxsat berilgan resursni tekshiring.'],
    ['Low risk nimani anglatadi?',['100% xavfsiz','Ma’lum signallar kam','Tekshiruv yo‘q'],1,'Low risk to‘liq xavfsizlik kafolati emas.'],
  ],
  en:[
    ['What should you do if someone asks for your password?',['Send it','Verify through an official channel','Open the link'],1,'Do not send your password in a message.'],
    ['Who can you give an OTP code to?',['Nobody','The person who sent the message','A friend'],0,'An OTP is confidential authentication data.'],
    ['What does HTTPS mean?',['100% safety','An encrypted connection','That a file is harmless'],1,'HTTPS protects transport; it does not guarantee that a site is trustworthy.'],
    ['How do you check a suspicious URL?',['Open it immediately','Use the URL scanner','Enter your password'],1,'Check the link before opening it.'],
    ['Which is an urgency signal?',['A meeting is tomorrow','Your account will close in 10 minutes','A thank-you message'],1,'Threats and short deadlines pressure you to act without checking.'],
    ['What do you do with an unknown file?',['Run it','Scan it statically first','Share it'],1,'Review its type, hash, and signals; do not open it.'],
    ['Which email parts matter?',['Only its color','Sender, subject, header, and body','Only the signature'],1,'Email is assessed using multiple signals.'],
    ['Which is a fake prize signal?',['Requesting an upfront payment','A normal greeting','An empty message'],0,'Requests for money or secrets in exchange for a prize are risky.'],
    ['When should a web resource be checked?',['An unauthorized aggressive scan','An authorized passive scan','By bypassing a password'],1,'Check only resources you own or are authorized to test.'],
    ['What does low risk mean?',['100% safe','Few known signals','No scan was performed'],1,'Low risk is not a guarantee of complete safety.'],
  ],
  fr:[
    ['Que faire si quelqu’un demande votre mot de passe ?',['L’envoyer','Vérifier par un canal officiel','Ouvrir le lien'],1,'N’envoyez pas votre mot de passe dans un message.'],
    ['À qui peut-on donner un code OTP ?',['À personne','À l’expéditeur du message','À un ami'],0,'Un OTP est une donnée d’authentification confidentielle.'],
    ['Que signifie HTTPS ?',['Une sécurité à 100 %','Une connexion chiffrée','Un fichier inoffensif'],1,'HTTPS protège le transport, mais ne garantit pas la fiabilité du site.'],
    ['Comment vérifier une URL suspecte ?',['L’ouvrir immédiatement','Utiliser le scanner d’URL','Saisir son mot de passe'],1,'Vérifiez le lien avant de l’ouvrir.'],
    ['Quel élément indique l’urgence ?',['Une réunion demain','Votre compte sera fermé dans 10 minutes','Un message de remerciement'],1,'Les menaces et délais courts poussent à agir sans vérifier.'],
    ['Que faire avec un fichier inconnu ?',['L’exécuter','Le vérifier statiquement d’abord','Le partager'],1,'Examinez son type, son hash et ses signaux ; ne l’ouvrez pas.'],
    ['Quelles parties d’un email sont importantes ?',['Sa couleur','Expéditeur, objet, en-têtes et contenu','Seulement la signature'],1,'Un email est évalué selon plusieurs signaux.'],
    ['Quel est un signe de faux gain ?',['Demander un paiement préalable','Un salut ordinaire','Un message vide'],0,'Les demandes d’argent ou de secrets contre un gain sont risquées.'],
    ['Quand vérifier une ressource web ?',['Avec un scan agressif non autorisé','Avec une vérification passive autorisée','En contournant un mot de passe'],1,'Vérifiez uniquement les ressources autorisées.'],
    ['Que signifie un risque faible ?',['100 % sûr','Peu de signaux connus','Aucun scan effectué'],1,'Un risque faible ne garantit pas une sécurité complète.'],
  ],
  de:[
    ['Was tun, wenn jemand nach Ihrem Passwort fragt?',['Es senden','Über einen offiziellen Kanal prüfen','Den Link öffnen'],1,'Senden Sie Ihr Passwort nicht per Nachricht.'],
    ['Wem dürfen Sie einen OTP-Code geben?',['Niemandem','Dem Absender','Einem Freund'],0,'Ein OTP ist eine vertrauliche Authentifizierungsinformation.'],
    ['Was bedeutet HTTPS?',['100 % Sicherheit','Eine verschlüsselte Verbindung','Eine harmlose Datei'],1,'HTTPS schützt den Transport, garantiert aber nicht die Vertrauenswürdigkeit einer Website.'],
    ['Wie prüfen Sie eine verdächtige URL?',['Sofort öffnen','Den URL-Scanner verwenden','Ihr Passwort eingeben'],1,'Prüfen Sie den Link vor dem Öffnen.'],
    ['Was ist ein Dringlichkeitssignal?',['Ein Treffen morgen','Ihr Konto wird in 10 Minuten geschlossen','Eine Dankesnachricht'],1,'Drohungen und kurze Fristen drängen zum Handeln ohne Prüfung.'],
    ['Was tun Sie mit einer unbekannten Datei?',['Ausführen','Zuerst statisch prüfen','Teilen'],1,'Prüfen Sie Typ, Hash und Signale; öffnen Sie sie nicht.'],
    ['Welche E-Mail-Teile sind wichtig?',['Nur die Farbe','Absender, Betreff, Header und Inhalt','Nur die Signatur'],1,'E-Mails werden anhand mehrerer Signale bewertet.'],
    ['Was ist ein Zeichen für einen falschen Gewinn?',['Eine Vorauszahlung verlangen','Ein normaler Gruß','Eine leere Nachricht'],0,'Geld- oder Geheimnisforderungen für einen Gewinn sind riskant.'],
    ['Wann sollte eine Webressource geprüft werden?',['Ein nicht autorisierter aggressiver Scan','Eine autorisierte passive Prüfung','Ein Passwort umgehen'],1,'Prüfen Sie nur eigene oder autorisierte Ressourcen.'],
    ['Was bedeutet ein niedriges Risiko?',['100 % sicher','Wenige bekannte Signale','Kein Scan durchgeführt'],1,'Niedriges Risiko ist keine Garantie vollständiger Sicherheit.'],
  ],
  ru:[
    ['Что делать, если у вас просят пароль?',['Отправить его','Проверить через официальный канал','Открыть ссылку'],1,'Не отправляйте пароль в сообщении.'],
    ['Кому можно сообщить код OTP?',['Никому','Отправителю сообщения','Другу'],0,'OTP — конфиденциальные данные аутентификации.'],
    ['Что означает HTTPS?',['100% безопасность','Зашифрованное соединение','Безопасность файла'],1,'HTTPS защищает канал, но не гарантирует надёжность сайта.'],
    ['Как проверить подозрительный URL?',['Сразу открыть','Использовать сканер URL','Ввести пароль'],1,'Проверьте ссылку перед открытием.'],
    ['Что является признаком срочности?',['Встреча завтра','Аккаунт будет закрыт через 10 минут','Сообщение с благодарностью'],1,'Угрозы и короткие сроки заставляют действовать без проверки.'],
    ['Что делать с неизвестным файлом?',['Запустить','Сначала проверить статически','Распространить'],1,'Проверьте тип, хеш и признаки; не открывайте файл.'],
    ['Какие части email важны?',['Только цвет','Отправитель, тема, заголовки и текст','Только подпись'],1,'Email оценивается по нескольким признакам.'],
    ['Что является признаком ложного выигрыша?',['Требование предоплаты','Обычное поздравление','Пустое сообщение'],0,'Опасны просьбы о деньгах или секретах под видом выигрыша.'],
    ['Когда проверять веб-ресурс?',['Несанкционированное агрессивное сканирование','Разрешённая пассивная проверка','Обход пароля'],1,'Проверяйте только свои или разрешённые ресурсы.'],
    ['Что означает низкий риск?',['100% безопасно','Мало известных признаков','Проверка не выполнялась'],1,'Низкий риск не гарантирует полной безопасности.'],
  ],
  ar:[
    ['ماذا تفعل إذا طلب أحدهم كلمة مرورك؟',['أرسلها','تحقق عبر قناة رسمية','افتح الرابط'],1,'لا ترسل كلمة مرورك في رسالة.'],
    ['لمن يمكن إعطاء رمز OTP؟',['لا أحد','مرسل الرسالة','صديق'],0,'رمز OTP من بيانات المصادقة السرية.'],
    ['ماذا يعني HTTPS؟',['أمان بنسبة 100٪','اتصال مشفّر','أن الملف غير ضار'],1,'يحمي HTTPS النقل ولا يضمن موثوقية الموقع.'],
    ['كيف تتحقق من رابط مشبوه؟',['افتحه فوراً','استخدم فاحص الروابط','أدخل كلمة المرور'],1,'تحقق من الرابط قبل فتحه.'],
    ['ما علامة الاستعجال؟',['اجتماع غداً','سيُغلق حسابك خلال 10 دقائق','رسالة شكر'],1,'التهديد والمهل القصيرة تدفعانك للتصرف دون تحقق.'],
    ['ماذا تفعل بملف مجهول؟',['تشغّله','تفحصه بشكل ثابت أولاً','تنشره'],1,'راجع نوعه وبصمته وإشاراته ولا تفتحه.'],
    ['ما أجزاء البريد المهمة؟',['لونه فقط','المرسل والموضوع والترويسات والمحتوى','التوقيع فقط'],1,'يُقيّم البريد وفق إشارات متعددة.'],
    ['ما علامة الجائزة الوهمية؟',['طلب دفعة مسبقة','تهنئة عادية','رسالة فارغة'],0,'طلبات المال أو الأسرار مقابل جائزة خطرة.'],
    ['متى يجب فحص مورد ويب؟',['فحص عدواني غير مصرح به','فحص سلبي مصرح به','تجاوز كلمة المرور'],1,'افحص مواردك أو الموارد المصرح بها فقط.'],
    ['ماذا يعني الخطر المنخفض؟',['آمن 100٪','إشارات معروفة قليلة','لم يُجر الفحص'],1,'الخطر المنخفض لا يضمن الأمان الكامل.'],
  ],
  zh:[
    ['有人索要密码时应该怎么做？',['发送密码','通过官方渠道核实','打开链接'],1,'不要在消息中发送密码。'],
    ['OTP 验证码可以告诉谁？',['任何人都不可以','发件人','朋友'],0,'OTP 是机密的身份验证信息。'],
    ['HTTPS 表示什么？',['百分之百安全','加密连接','文件没有危害'],1,'HTTPS 保护传输，但不保证网站可信。'],
    ['如何检查可疑链接？',['立即打开','使用链接扫描器','输入密码'],1,'打开链接前先进行检查。'],
    ['哪一项表示紧迫性？',['明天开会','你的账户将在十分钟后关闭','感谢消息'],1,'威胁和短期限会让人未经核实就行动。'],
    ['遇到未知文件应该怎么做？',['直接运行','先进行静态检查','分享给别人'],1,'检查类型、哈希和信号，不要打开。'],
    ['邮件哪些部分很重要？',['只有颜色','发件人、主题、邮件头和正文','只有签名'],1,'邮件会根据多个信号进行评估。'],
    ['哪一项是假奖品信号？',['要求预付款','普通问候','空消息'],0,'以奖品为名索要金钱或秘密信息很危险。'],
    ['什么时候检查网站资源？',['未经授权的攻击性扫描','获授权的被动检查','绕过密码'],1,'只检查自己拥有或获授权的资源。'],
    ['低风险表示什么？',['百分之百安全','已知信号较少','没有执行检查'],1,'低风险不等于完全安全。'],
  ]
};

export function EducationQuiz(){
  const locale=useLocale();
  const questions=quizData[locale]||quizData.uz;
  const [questionIndex,setQuestionIndex]=useState(0),[answers,setAnswers]=useState([]),[done,setDone]=useState(false);
  const currentQuestion=questions[questionIndex];
  const selectedAnswer=answers[questionIndex];
  const choose=answerIndex=>{if(selectedAnswer===undefined)setAnswers(previous=>Object.assign([...previous],{[questionIndex]:answerIndex}))};
  const next=()=>questionIndex<questions.length-1?setQuestionIndex(index=>index+1):setDone(true);
  const restart=()=>{setQuestionIndex(0);setAnswers([]);setDone(false)};
  const score=answers.reduce((total,answer,index)=>total+(answer===questions[index][2]?1:0),0);
  if(done)return <div className="quizCard"><div className="quizResult"><I.Trophy/><h2>{t('quiz.finished',{},locale)}</h2><strong>{score} / {questions.length}</strong><p>{score>=8?t('quiz.good',{},locale):score>=5?t('quiz.reinforce',{},locale):t('quiz.review',{},locale)}</p><button className="primary" onClick={restart}><I.RotateCcw/> {t('common.restart',{},locale)}</button></div></div>;
  return <div className="quizCard" key={questionIndex}><div className="quizTop"><span>{t('quiz.question',{},locale)} {questionIndex+1} / {questions.length}</span><span>{answers.filter(answer=>answer!==undefined).length} {t('quiz.answers',{},locale)}</span></div><h2>{currentQuestion[0]}</h2><div className="quizOptions">{currentQuestion[1].map((option,index)=><button key={option} className={selectedAnswer===undefined?'':selectedAnswer===index?(index===currentQuestion[2]?'correct':'wrong'):(index===currentQuestion[2]?'correct':'')} onClick={()=>choose(index)}>{String.fromCharCode(65+index)}. {option}</button>)}</div>{selectedAnswer!==undefined&&<div className={'quizFeedback '+(selectedAnswer===currentQuestion[2]?'correctText':'wrongText')}><b>{selectedAnswer===currentQuestion[2]?t('quiz.correct',{},locale):t('quiz.wrong',{},locale)}</b><p>{currentQuestion[3]}</p><button className="primary" onClick={next}>{questionIndex===questions.length-1?t('quiz.showResult',{},locale):t('common.next',{},locale)} <I.ArrowRight/></button></div>}</div>;
}
