<?php
// Arm U / D-079 Phase B — benign mail check helper (read-only except one benign
// message per case). Runs INSIDE a clone container on armu-phase2-net.
//
// env: ARMU_GM_HOST (armu-greenmail) ARMU_GM_PORT (3143) ARMU_GM_SMTP (3025)
//      ARMU_GM_USER ARMU_GM_PASS ARMU_GM_TO ARMU_GM_SUBJECT ARMU_GM_MODE
//      mode = login | send | verify
// Never prints the password.
$host = getenv('ARMU_GM_HOST') ?: 'armu-greenmail';
$imap = (int) (getenv('ARMU_GM_PORT') ?: 3143);
$smtp = (int) (getenv('ARMU_GM_SMTP') ?: 3025);
$user = (string) getenv('ARMU_GM_USER');
$pass = (string) getenv('ARMU_GM_PASS');
$to   = getenv('ARMU_GM_TO') ?: ($user . '@localhost');
$subj = getenv('ARMU_GM_SUBJECT') ?: 'armu-probe';
$mode = getenv('ARMU_GM_MODE') ?: 'login';

function imap_login($host, $port, $user, $pass) {
    $f = @fsockopen($host, $port, $e, $s, 5);
    if (!$f) { return array(null, 'tcp-fail'); }
    stream_set_timeout($f, 5);
    fgets($f, 512); // greeting
    fwrite($f, 'a1 LOGIN "' . $user . '" "' . $pass . "\"\r\n");
    $res = 'NONE';
    while (($line = fgets($f, 512)) !== false) {
        if (preg_match('/^a1 (OK|NO|BAD)/i', $line, $m)) { $res = strtoupper($m[1]); break; }
    }
    return array($f, $res);
}

if ($mode === 'login') {
    list($f, $res) = imap_login($host, $imap, $user, $pass);
    if ($f) { fwrite($f, "a2 LOGOUT\r\n"); fclose($f); }
    echo 'tcp=' . ($f ? 1 : 0) . ' login=' . ($res === 'OK' ? 1 : 0) . ' result=' . $res . "\n";
    exit($res === 'OK' ? 0 : 1);
}

if ($mode === 'send') {
    $f = @fsockopen($host, $smtp, $e, $s, 5);
    if (!$f) { echo "smtp=0\n"; exit(1); }
    stream_set_timeout($f, 5);
    $read = function () use ($f) { $out = ''; while (($l = fgets($f, 512)) !== false) { $out .= $l; if (strlen($l) < 4 || $l[3] !== '-') break; } return $out; };
    $say = function ($cmd) use ($f) { fwrite($f, $cmd . "\r\n"); };
    $read();
    $say('EHLO armu-phase2-net'); $read();
    $say('MAIL FROM:<probe@localhost>'); $read();
    $say('RCPT TO:<' . $to . '>'); $rcpt = $read();
    $say('DATA'); $read();
    $body = "From: probe@localhost\r\nTo: " . $to . "\r\nSubject: " . $subj . "\r\n"
          . "Date: " . date('r') . "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\n"
          . "Benign Arm U lab probe (D-079 Phase B). No exploit, no attachment.\r\n";
    fwrite($f, $body . "\r\n.\r\n");
    $end = $read();
    $say('QUIT'); fclose($f);
    $ok = (bool) preg_match('/^250/m', $rcpt) && (bool) preg_match('/^250/m', $end);
    echo 'smtp=' . ($ok ? 1 : 0) . ' to=' . $to . ' subject=' . $subj . "\n";
    exit($ok ? 0 : 1);
}

if ($mode === 'verify') {
    list($f, $res) = imap_login($host, $imap, $user, $pass);
    if (!$f || $res !== 'OK') { echo "login=0 result=$res count=0\n"; exit(1); }
    fwrite($f, "a3 SELECT INBOX\r\n");
    while (($line = fgets($f, 512)) !== false) { if (preg_match('/^a3 (OK|NO|BAD)/i', $line)) break; }
    fwrite($f, 'a4 SEARCH SUBJECT "' . $subj . "\"\r\n");
    $ids = '';
    while (($line = fgets($f, 512)) !== false) {
        if (preg_match('/^\* SEARCH(.*)$/i', $line, $m)) { $ids = trim($m[1]); }
        if (preg_match('/^a4 (OK|NO|BAD)/i', $line)) break;
    }
    fwrite($f, "a5 LOGOUT\r\n"); fclose($f);
    $n = $ids === '' ? 0 : count(preg_split('/\s+/', $ids));
    echo 'login=1 count=' . $n . ' ids=[' . $ids . "] subject=$subj\n";
    exit(0);
}

echo "unknown mode\n";
exit(2);
