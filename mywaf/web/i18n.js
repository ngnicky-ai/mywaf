'use strict';
/* MyWAF 콘솔 — 테마(어두운/밝은)와 언어(한국어/English).
 * <head> 에서 app.js 보다 먼저 읽혀, 화면이 그려지기 전에 테마를 정한다(깜박임 방지).
 * 번역 방식: 화면 문구의 한국어 원문을 키로 삼아 EN 사전에서 찾는다. 없으면 한국어를 그대로 보여 준다.
 *  - JS 가 만드는 문구: t('한국어 {n}', { n }) 로 감싼다.
 *  - index.html 의 고정 문구: 처음 읽을 때 원문을 기억해 두고, 언어를 바꿀 때마다 다시 바꾼다.
 *    굵은 글씨처럼 태그가 섞인 문단은 data-i18n-html="키" 로 문단 전체를 바꾼다. */
(function () {
  const store = {
    get: (k) => { try { return localStorage.getItem(k); } catch { return null; } },
    set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* 저장 불가 환경 */ } },
  };
  const sysDark = () => window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches;
  const navKo = () => (navigator.language || 'ko').toLowerCase().startsWith('ko');

  const EN = {
    // ---- 공통 · 상수
    'SQL 인젝션': 'SQL injection', '파일 접근(LFI)': 'File access (LFI)', '명령 실행(RCE)': 'Command exec (RCE)', '원격 파일 포함': 'Remote file inclusion',
    'PHP 주입': 'PHP injection', '파일 업로드': 'File upload', '스캐너': 'Scanner', '프로토콜': 'Protocol', '사용자 정의': 'Custom', 'IP 차단': 'IP block', '요청 수 제한': 'Rate limit',
    '끔': 'Off', '탐지': 'Detected', '차단': 'Blocked', '통과': 'Passed', '끔@mode': 'Off', '탐지@mode': 'Detect', '차단@mode': 'Block', '보호 대상@one': 'Target', '요청@one': 'Request',
    '검사하지 않고 통과': 'Passes without inspection', '기록만 하고 통과': 'Logs and lets through', '임계값 이상 차단': 'Blocks at or above threshold',
    '전체 따름': 'Inherit', '탐지만': 'Detect only', '즉시 차단': 'Block now', '검사 끔': 'No inspection',
    '치명': 'Critical', '높음': 'High', '보통': 'Medium', '낮음': 'Low', '정보': 'Info',
    '대시보드': 'Dashboard', '실시간 로그': 'Live logs', '보호 대상': 'Targets', '룰 관리': 'Rules', '룰 테스터': 'Rule tester', '정책': 'Policy', '설정 · 감사': 'Settings · Audit', '설정·감사': 'Settings · Audit',
    '기본 사이트': 'Default site', '사용': 'On', '중지': 'Off', '편집': 'Edit', '삭제': 'Delete', '로그': 'Logs', '저장': 'Save', '취소': 'Cancel', '닫기 ✕': 'Close ✕', '변경': 'Change',
    '데이터 없음': 'No data', '없음': 'None', '(없음)': '(none)', '오류': 'Error', '수신 중': 'Listening',
    // ---- API · 화면 전환
    '로그인이 필요합니다': 'Login required', '비밀번호를 먼저 바꿔야 합니다': 'You must change your password first',
    '모드: {m}': 'Mode: {m}', '보호 대상 {n}개 · 수신 중 {m}개': '{n} targets · {m} listening',
    '실시간 연결됨': 'Live', '재연결 중…': 'Reconnecting…', '연결 중': 'Connecting',
    // ---- 대시보드
    '분당 평균 {n}건': '{n} per minute on average', '이 대상만 따로 지정 · ': 'Set for this target · ', '{sub} · 임계 {n}점': '{sub} · threshold {n}',
    '룰': 'Rule', '이름': 'Name', '횟수': 'Hits', '경로': 'Path', '이벤트': 'Events', 'IP 차단 해제': 'Unblock IP', '차단 해제': 'Unblock',
    '아직 탐지된 공격이 없습니다': 'No attacks detected yet', '갱신 {t}': 'Updated {t}',
    '시간대별 요청 막대 그래프': 'Requests over time (bar chart)', '{t} · 전체 {a} · 탐지 {d} · 차단 {b}': '{t} · total {a} · detected {d} · blocked {b}',
    '{name} (삭제됨)': '{name} (deleted)', '구분 없음 (1.1 이전 기록)': 'Unattributed (before 1.1)',
    'WAF 포트': 'WAF port', '실제 서버': 'Real server', '요청': 'Requests', '공격 비율': 'Attack ratio', '등록된 보호 대상이 없습니다': 'No targets registered',
    '{ip} 를 차단 목록에 추가할까요?\n이 IP의 모든 요청이 모드와 무관하게 403으로 차단됩니다.': 'Add {ip} to the block list?\nEvery request from this IP will get 403, whatever the mode.',
    '{ip} 차단됨': '{ip} blocked', '{ip} 차단 해제됨': '{ip} unblocked',
    // ---- 실시간 로그 · 이벤트
    '조건에 맞는 이벤트가 없습니다': 'No events match the filter', '{n}건 표시 (최신순, 최대 300건)': '{n} shown (newest first, max 300)',
    '시간': 'Time', '출발 IP': 'Source IP', '차단 목록에 있음': 'On block list', 'User-Agent': 'User-Agent',
    '판정': 'Verdict', '응답': 'Response', '적용 모드': 'Applied mode', '점수': 'Score', '{s}점 (임계 {t}점)': '{s} points (threshold {t})', '대표 유형': 'Main category',
    '걸린 룰 {n}개': '{n} matched rules', '검사 위치': 'Location', '탐지 문자열': 'Matched string', '반영': 'Counted', '차단 점수에 합산': 'Added to block score', '기록만': 'Logged only',
    '요청 본문 (앞 1KB)': 'Request body (first 1 KB)', '이 IP 차단': 'Block this IP', '이 IP 이벤트만 보기': 'Only this IP\'s events', '룰 {id} 편집': 'Edit rule {id}',
    'IP 차단 목록': 'IP block list', '요청 수 제한 초과 ({n}회/{w}초)': 'Rate limit exceeded ({n} per {w}s)', '요청 본문 크기 초과': 'Request body too large',
    // ---- 룰
    '{n}개 표시 · 전체 {t}개 중 {o}개 사용': '{n} shown · {o} of {t} in use', '사용/중지': 'On/Off', '룰 {id} 사용': 'Rule {id} on', '룰 {id} 모드': 'Rule {id} mode',
    '조건에 맞는 룰이 없습니다': 'No rules match the filter', '새 룰 만들기': 'New rule', 'ID': 'ID', '비우면 109001부터 자동': 'Leave empty for auto (from 109001)',
    '유형': 'Category', '심각도': 'Severity', '점수 (0~100)': 'Score (0–100)', '룰 모드': 'Rule mode', '검사 대상': 'Targets', '변환 (위에서부터 순서대로 적용)': 'Transforms (applied top to bottom)',
    '연산자': 'Operator', '패턴': 'Pattern', '설명': 'Description', '영어 이름 (선택)': 'English name (optional)', '영어 설명 (선택)': 'English description (optional)',
    'regex: Go RE2 정규식 · contains: 부분 문자열 · pm: 공백으로 구분한 단어 중 하나 포함 · notpm: 목록에 없으면 걸림 · length_gt: 길이가 숫자보다 크면 · eq: 정확히 일치':
      'regex: Go RE2 regular expression · contains: substring · pm: contains any of the space-separated words · notpm: matches if not in the list · length_gt: longer than the number · eq: exact match',
    '룰 {id} 저장 — 즉시 적용됨': 'Rule {id} saved — applied immediately', '룰 {id}: {what} — 즉시 적용됨': 'Rule {id}: {what} — applied immediately', '모드 {m}': 'mode {m}',
    '룰 {id} "{name}" 을(를) 삭제할까요?\n일시적으로 끄려면 삭제 대신 "사용" 스위치를 끄세요.': 'Delete rule {id} "{name}"?\nTo turn it off for a while, switch it off instead of deleting.',
    '룰 {id} 삭제': 'Rule {id} deleted',
    // ---- 룰 테스터
    '정상 요청': 'Normal request', '로그인 우회': 'Login bypass', '경로 이동': 'Path traversal', '명령 실행': 'Command exec', '문장 검색(오탐 확인)': 'Sentence search (false positive check)',
    '차단 — 403 응답': 'Blocked — 403 response', '탐지 — 통과하지만 기록': 'Detected — passes but is logged', '통과 — 걸린 룰 없음': 'Pass — no rule matched',
    '현재 정책 ({m} 모드)에서': 'Under the current policy ({m} mode)', '임계값': 'Threshold', '점수 {s} / 임계 {t}': 'Score {s} / threshold {t}', ' · 즉시 차단 룰에 걸림': ' · hit a block-now rule',
    '차단 모드였다면 →': 'In block mode →', '걸린 룰이 없습니다.': 'No rule matched.',
    // ---- 정책
    '차단 모드로 바꿀까요?\n임계값 이상인 요청이 즉시 403으로 차단됩니다. 탐지 모드에서 오탐을 먼저 확인했는지 점검하세요.': 'Switch to block mode?\nRequests at or above the threshold will get 403 immediately. Make sure you checked false positives in detect mode first.',
    '검사를 끌까요?\nIP 차단 목록을 제외한 모든 요청이 검사 없이 통과합니다.': 'Turn inspection off?\nAll requests except the IP block list will pass without inspection.',
    '모드 변경: {m} — 즉시 적용됨': 'Mode changed: {m} — applied immediately', '저장됨 — 즉시 적용': 'Saved — applied immediately', '정책 저장 — 즉시 적용됨': 'Policy saved — applied immediately',
    // ---- 보호 대상
    '보호 대상 {n}개 · 수신 중 {m}개 · 전체 정책 모드: {mode}': '{n} targets · {m} listening · global mode: {mode}', '{name} 사용': '{name} on', '{name} 모드': '{name} mode',
    '등록된 보호 대상이 없습니다. <b>+ 보호 대상 추가</b>로 등록하세요.': 'No targets yet. Add one with <b>+ Add target</b>.',
    '보호 대상 추가': 'Add target', '보호 대상 편집 — {name}': 'Edit target — {name}', '예: bWAPP': 'e.g. bWAPP', '모드': 'Mode', '보호 대상 주소 (실제 웹 서버)': 'Target address (real web server)', '메모': 'Note',
    '사용자는 <span class="mono">http://{host}:<b id="sPortEcho">{port}</b>/</span> 로 접속하고, MyWAF가 검사한 뒤 보호 대상 주소로 중계합니다. WAF 포트는 1024 이상이어야 하며 관리 콘솔(9090)·다른 보호 대상과 겹칠 수 없습니다. 보호 대상 주소에 MyWAF 자신의 포트를 넣으면 거부됩니다.':
      'Users connect to <span class="mono">http://{host}:<b id="sPortEcho">{port}</b>/</span>; MyWAF inspects the request and relays it to the target address. The WAF port must be 1024 or higher and cannot clash with the admin console (9090) or another target. An address pointing at MyWAF\'s own ports is refused.',
    '보호 대상 "{name}" 저장 — :{port} → {backend}': 'Target "{name}" saved — :{port} → {backend}',
    '"{name}" 을(를) 중지할까요?\n포트 {port} 를 닫으므로 이 주소로 오는 접속이 끊깁니다.': 'Turn off "{name}"?\nPort {port} will be closed and connections to it will drop.',
    '사용 — 포트 {port} 열림': 'on — port {port} opened', '중지 — 포트 {port} 닫힘': 'off — port {port} closed', '{name}: {what} — 즉시 적용됨': '{name}: {what} — applied immediately',
    '보호 대상 "{name}" (:{port} → {backend}) 을(를) 삭제할까요?\n포트 {port} 가 닫힙니다. 지난 로그는 남습니다.\n잠시 멈추려면 삭제 대신 "사용" 스위치를 끄세요.': 'Delete target "{name}" (:{port} → {backend})?\nPort {port} will be closed. Past logs are kept.\nTo pause it, switch it off instead of deleting.',
    '보호 대상 "{name}" 삭제': 'Target "{name}" deleted',
    // ---- 설정
    '버전': 'Version', '가동 시간': 'Uptime', '{d}일 {h}시간 {m}분': '{d}d {h}h {m}m', '콘솔 주소': 'Console address', ' · 수신 안 함': ' · not listening',
    '모드 · 임계': 'Mode · threshold', '{m} · {n}점': '{m} · {n} points', '{e} / {t}개 사용': '{e} of {t} in use', '메모리 이벤트': 'Events in memory', '{n}건 (최대 20,000)': '{n} (max 20,000)', '기록 없음': 'No records',
    '새 비밀번호 두 칸이 서로 다릅니다': 'The two new passwords do not match', '비밀번호를 바꿨습니다': 'Password changed',
    '밝은 화면으로': 'Switch to light theme', '어두운 화면으로': 'Switch to dark theme',
    // ---- index.html 고정 문구
    'MyWAF 관리 콘솔': 'MyWAF Admin Console', '웹 방화벽 관리 콘솔에 로그인하세요': 'Sign in to the web application firewall console', '아이디': 'Username', '비밀번호': 'Password', '로그인': 'Sign in',
    '비밀번호를 바꿔 주세요': 'Please change your password', '초기 비밀번호로 로그인했습니다. 계속하려면 8자 이상의 새 비밀번호를 정하세요.': 'You signed in with the initial password. Choose a new password of 8+ characters to continue.',
    '현재 비밀번호': 'Current password', '새 비밀번호': 'New password', '새 비밀번호 확인': 'Confirm new password', '변경하고 계속': 'Change and continue',
    '정책 화면으로 이동': 'Go to policy', '로그아웃': 'Sign out',
    '1시간': '1 hour', '6시간': '6 hours', '24시간': '24 hours', '전체 보호 대상': 'All targets', '전체 요청': 'Total requests', '탐지 (통과·기록)': 'Detected (passed, logged)', '룰에 걸렸지만 통과': 'Matched rules but passed',
    '403 · 413 · 429 응답': '403 · 413 · 429 responses', '(탐지+차단) ÷ 전체': '(detected + blocked) ÷ total', '현재 모드': 'Current mode', '시간대별 요청': 'Requests over time', '정상': 'Normal',
    '보호 대상별 요청': 'Requests by target', '이름을 누르면 그 대상만 보기': 'Click a name to see only that target', '공격 유형': 'Attack categories', '이벤트 수 (차단)': 'Events (blocked)',
    '상위 공격 IP': 'Top attacking IPs', '많이 걸린 룰': 'Top rules', '클릭하면 로그로 이동': 'Click to open logs', '공격받은 경로': 'Attacked paths',
    '전체 판정': 'All verdicts', '전체 유형': 'All categories', 'URI · 룰 이름 · User-Agent  (rule:100101)': 'URI · rule name · User-Agent  (rule:100101)', '검색': 'Search', '조회': 'Search', '초기화': 'Reset', '실시간': 'Live', '메서드': 'Method',
    '+ 보호 대상 추가': '+ Add target', 'WAF 접속 주소': 'WAF address', '보호 대상 (실제 서버)': 'Target (real server)', '상태': 'Status', '요청 (1시간)': 'Requests (1 h)',
    '이름 · ID · 패턴 검색': 'Search name · ID · pattern', '룰 검색': 'Search rules', '전체 상태': 'All states', '+ 새 룰': '+ New rule',
    '가상 요청': 'Test request', '실제 트래픽에는 영향 없음': 'Does not affect real traffic', '헤더': 'Headers', '(한 줄에 하나, 이름: 값)': '(one per line, Name: value)', '본문': 'Body', '검사 실행': 'Run test', '검사 결과': 'Result',
    '동작 모드': 'Operating mode', '누르면 즉시 적용': 'Applies as soon as you click', '검사하지 않고 그대로 통과 (IP 목록만 적용)': 'Pass everything without inspection (IP lists still apply)',
    '공격을 기록만 하고 통과 — 도입 초기·오탐 관찰용': 'Log attacks but let them through — for rollout and false-positive review', '점수가 임계값 이상이면 403으로 차단': 'Block with 403 when the score reaches the threshold',
    '탐지 기준': 'Detection', '차단 임계 점수': 'Block threshold', '걸린 룰의 점수 합이 이 값 이상이면 공격으로 판정 (기본 5 = 치명 룰 1개)': 'A request is an attack when its matched rule scores add up to this (default 5 = one critical rule)',
    '본문 검사 한도 (KB)': 'Body inspection limit (KB)', '최대 요청 수': 'Max requests', '기간 (초)': 'Window (seconds)', '한 IP가 기간 안에 이 횟수를 넘기면 차단 모드에서 429 응답': 'An IP exceeding this within the window gets 429 in block mode',
    '차단 IP': 'Blocked IPs', '한 줄에 하나 (IP 또는 CIDR)': 'One per line (IP or CIDR)', '모드와 무관하게 항상 403': 'Always 403, whatever the mode', '신뢰 IP': 'Trusted IPs', '한 줄에 하나': 'One per line',
    '검사 없이 통과 (모니터링 장비 등)': 'Pass without inspection (monitoring tools etc.)', '관리 콘솔 허용 IP': 'Console allowed IPs', '여기 없는 IP는 콘솔에 접속할 수 없음': 'IPs not listed here cannot reach the console', '정책 저장': 'Save policy',
    '시스템 정보': 'System info', '비밀번호 변경': 'Change password', '새 비밀번호 (8자 이상)': 'New password (8+ characters)', '감사 로그': 'Audit log', '콘솔에서 누가 무엇을 바꿨는지 (최근 200건)': 'Who changed what in the console (latest 200)',
    '왼쪽에 요청을 입력하고 <b>검사 실행</b>을 누르세요.<br>예시 버튼으로 공격 요청을 바로 채울 수 있습니다.': 'Enter a request on the left and press <b>Run test</b>.<br>The sample buttons fill in attack requests for you.',
    '사용자': 'User', '접속 IP': 'Client IP', '작업': 'Action', '내용': 'Detail', '이벤트 상세': 'Event detail', '룰 편집': 'Edit rule', '테마': 'Theme', '언어': 'Language',
  };

  // 태그가 섞인 문단 (index.html 의 data-i18n-html)
  const EN_HTML = {
    sitesHelp: 'Users come in through the <b>WAF address</b>; MyWAF inspects each request and relays it to the <b>target</b>. Each target has its own port, so several web servers can be protected at once. Mode — <b>Inherit</b>: the mode on the Policy page · <b>Detect</b> · <b>Block</b> · <b>No inspection</b>: set for this target only. Rules, threshold and IP lists are shared by all targets. Adding, editing and deleting apply as soon as you save (no restart). To force traffic through the WAF, block the server\'s original port with a firewall.',
    rulesHelp: 'Rule mode — <b>Inherit</b>: follows the policy mode · <b>Detect only</b>: logs but is left out of the block score · <b>Block now</b>: blocks on a match whatever the threshold · <b>Off</b>: not evaluated. Changes apply as soon as you save (no restart).',
    policyTargets: 'Register, edit and delete the web servers to protect on the <a href="#sites">Targets</a> page. The mode, threshold and IP lists on this page apply to every target.',
  };

  const missing = new Set();
  const I = (window.I18N = {
    lang: store.get('mywaf.lang') || (navKo() ? 'ko' : 'en'),
    theme: store.get('mywaf.theme') || (sysDark() ? 'dark' : 'light'),
    missing,
    /* t('보호 대상 {n}개', { n: 3 }) */
    /* '차단@mode' 처럼 @뒤에 쓰임새를 붙이면 영어만 다르게 고를 수 있다. 한국어 화면에는 @ 앞만 보인다. */
    t(ko, vars) {
      let s = ko.split('@')[0];
      if (I.lang === 'en') {
        if (EN[ko] !== undefined) s = EN[ko];
        else if (/[\uac00-\ud7a3]/.test(ko) && !missing.has(ko)) { missing.add(ko); console.warn('[i18n] 번역 없음:', ko); }
      }
      return vars ? s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? vars[k] : m)) : s;
    },
    locale: () => (I.lang === 'en' ? 'en-US' : 'ko-KR'),
    applyTheme() {
      document.documentElement.dataset.theme = I.theme;
    },
    setTheme(v) { I.theme = v; store.set('mywaf.theme', v); I.applyTheme(); },
    setLang(v) { I.lang = v; store.set('mywaf.lang', v); I.applyStatic(); },
    _snap: null,
    /* index.html 고정 문구를 현재 언어로 바꾼다. 처음 부를 때 한국어 원문을 기억해 둔다. */
    applyStatic() {
      document.documentElement.lang = I.lang;
      const ko = /[\uac00-\ud7a3]/;
      if (!I._snap) {
        const snap = { text: [], attr: [], html: [] };
        const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
          acceptNode: (n) => (n.parentElement.closest('[data-i18n-html],script,style') || !ko.test(n.data) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
        });
        for (let n; (n = walk.nextNode());) snap.text.push({ n, ko: n.data, key: n.parentElement.dataset.i18n });
        for (const el of document.body.querySelectorAll('[placeholder],[title],[aria-label]')) {
          for (const a of ['placeholder', 'title', 'aria-label']) if (el.hasAttribute(a) && ko.test(el.getAttribute(a))) snap.attr.push({ el, a, ko: el.getAttribute(a) });
        }
        for (const el of document.body.querySelectorAll('[data-i18n-html]')) snap.html.push({ el, ko: el.innerHTML });
        snap.title = document.title;
        I._snap = snap;
      }
      const s = I._snap;
      for (const x of s.text) {
        const m = x.ko.match(/^(\s*)([\s\S]*?)(\s*)$/);
        x.n.data = m[1] + I.t(x.key || m[2]) + m[3];
      }
      for (const x of s.attr) x.el.setAttribute(x.a, I.t(x.ko));
      for (const x of s.html) x.el.innerHTML = I.lang === 'en' && EN_HTML[x.el.dataset.i18nHtml] ? EN_HTML[x.el.dataset.i18nHtml] : x.ko;
      document.title = I.t(s.title);
    },
  });
  I.applyTheme();
  document.documentElement.lang = I.lang;
})();
