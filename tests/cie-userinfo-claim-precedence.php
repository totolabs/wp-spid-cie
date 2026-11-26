<?php
declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

// H-UI-4: precedenza dei claim di protocollo dell'ID Token sulla UserInfo.
// In handleCallback i claim finali sono array_merge(ID Token, UserInfo): senza correzione una UserInfo
// VERIFICATA (H-UI-3) sovrascrive i claim di protocollo gia' validati nell'ID Token, in particolare acr,
// che a valle diventa last_id_token_acr (public) e poi la user meta _spidcie_last_acr (WpAuthService).
// Contratto: per iss, aud, exp, iat, nonce, acr, auth_time vale il valore dell'ID Token; se l'ID Token non
// ha il claim, la UserInfo non puo' introdurlo. Il sub resta gestito dal ripristino H-UI-1, invariato.
// Gli attributi utente continuano a venire dalla UserInfo.
//
// La UserInfo di ogni positivo SUPERA il contratto H-UI-3: JWE simulato (decrypter STUB) che contiene un JWS
// RS256 firmato DAVVERO con una coppia RSA sintetica generata a runtime e verificato dal TokenValidator reale
// (solo validateIdToken e l'orologio sono fissati). iss === issuer, aud contiene client_id, exp/iat validi,
// sub === sub dell'ID Token. Differisce dall'ID Token SOLO sui claim di protocollo non legati da H-UI-3.
// Solo fixture sintetiche: nessuna rete, nessuna chiave reale o storica, nessun provider reale.
// I test passano da handleCallback e non usano simboli nuovi: sul codice senza correzione il rosso e'
// "claim di protocollo sovrascritti dalla UserInfo", non un fatal.

error_reporting(E_ALL);

// --- Stub WordPress minimi ---
function sanitize_key($v) { return preg_replace('/[^a-z0-9_\-]/', '', strtolower((string) $v)); }
function sanitize_text_field($v) { return trim((string) $v); }
function wp_unslash($v) { return $v; }
function __($t, $d = 'default') { return $t; }
function wp_generate_uuid4() { return '00000000-0000-4000-8000-000000000000'; }
function wp_json_encode($v, $f = 0, $d = 512) { return json_encode($v, $f, $d); }
function is_wp_error($thing) { return $thing instanceof WP_Error; }
class WP_Error {
    private $code;
    private $msg;
    public function __construct($code = '', $msg = '', $data = '') { $this->code = $code; $this->msg = $msg; }
    public function get_error_code() { return $this->code; }
    public function get_error_message() { return $this->msg; }
}

const CP_ACCESS_TOKEN = 'AT-SEGRETO-cp-0001';
const CP_ID_TOKEN = 'IDT-SEGRETO.cp.0001';
const CP_ISSUER = 'https://op.example.test';
const CP_CLIENT_ID = 'https://sp.example.test';
const CP_USERINFO_URL = 'https://op.example.test/userinfo';
const CP_JWKS_URL = 'https://op.example.test/jwks';
const CP_KID = 'cp-kid-op-SEGRETO-7e3a1b9c';

$GLOBALS['cp_userinfo_body'] = '';
$GLOBALS['cp_jwks_body'] = '';
function wp_remote_post($url, $args = []) {
    return ['response' => ['code' => 200], 'body' => json_encode(['access_token' => CP_ACCESS_TOKEN, 'id_token' => CP_ID_TOKEN, 'token_type' => 'Bearer'])];
}
// Lo stub risponde per URL: UserInfo e jwks_uri; qualunque altro URL fallisce.
function wp_remote_get($url, $args = []) {
    $url = (string) $url;
    if ($url === CP_USERINFO_URL) { return ['response' => ['code' => 200], 'headers' => [], 'body' => $GLOBALS['cp_userinfo_body']]; }
    if ($url === CP_JWKS_URL) { return ['response' => ['code' => 200], 'headers' => [], 'body' => $GLOBALS['cp_jwks_body']]; }
    return new WP_Error('unexpected_url', 'URL non previsto nei test.');
}
function wp_remote_retrieve_response_code($r) { return $r['response']['code'] ?? 0; }
function wp_remote_retrieve_body($r) { return $r['body'] ?? ''; }

// Il vendor emette deprecation di terze parti su PHP recenti al caricamento: silenziate SOLO durante l'include.
error_reporting(E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);
require_once __DIR__ . '/../vendor/autoload.php';
error_reporting(E_ALL);
require_once __DIR__ . '/../includes/Logging/Logger.php';
require_once __DIR__ . '/../includes/Core/PkceService.php';
require_once __DIR__ . '/../includes/Core/StateNonceStore.php';
require_once __DIR__ . '/../includes/Core/TokenValidator.php';
require_once __DIR__ . '/../includes/Core/OidcClient.php';

use phpseclib3\Crypt\RSA;

class CP_Logger extends WP_SPID_CIE_OIDC_Logger {
    public $lines = [];
    public function error(string $message, array $context = []): void { $this->lines[] = $message . ' ' . json_encode($context); }
    public function warn(string $message, array $context = []): void { $this->lines[] = $message . ' ' . json_encode($context); }
    public function info(string $message, array $context = []): void { $this->lines[] = $message . ' ' . json_encode($context); }
    public function debug(string $message, array $context = []): void {}
}
class CP_StateStore implements WP_SPID_CIE_OIDC_StateNonceStoreInterface {
    public function store(string $state, array $context, int $ttl): bool { return true; }
    public function consume(string $state): ?array {
        return ['nonce' => 'NONCE-idt', 'code_verifier' => 'VERIFIER-cp', 'provider' => 'cie', 'target_url' => 'https://sp.example.test/'];
    }
}
// Solo l'ID Token e' fissato (gia' validato altrove) e l'orologio e' deterministico.
// La verifica della UserInfo (firma e claim) e' quella EREDITATA reale.
class CP_TokenValidator extends WP_SPID_CIE_OIDC_TokenValidator {
    public $payload = [];
    public $now = 0;
    public function validateIdToken(string $idToken, array $providerConfig, string $expectedNonce, string $correlationId) {
        return $this->payload;
    }
    protected function currentTime(): int { return $this->now; }
}

// --- Raccolta esiti: tutti i casi vengono eseguiti, poi esito unico ---
$CP_TOTAL = 0;
$CP_FAILED = [];
function cp_check(bool $condition, string $message): void {
    global $CP_TOTAL, $CP_FAILED;
    $CP_TOTAL++;
    if (!$condition) { $CP_FAILED[] = $message; }
}

function cp_b64u(string $s): string { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }
function cp_b64u_dec(string $s): string {
    $s = strtr($s, '-_', '+/');
    return (string) base64_decode($s . str_repeat('=', (4 - strlen($s) % 4) % 4));
}
function cp_json($v): string { return (string) json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE); }
// JWS compact RS256 firmato davvero con la chiave data.
function cp_jws(array $claims, $priv, array $header = ['alg' => 'RS256', 'kid' => CP_KID]): string {
    $input = cp_b64u(cp_json($header)) . '.' . cp_b64u(cp_json($claims));
    return $input . '.' . cp_b64u($priv->withPadding(RSA::SIGNATURE_PKCS1)->withHash('sha256')->sign($input));
}
function cp_jwe(string $inner): string {
    return cp_b64u('{"alg":"RSA-OAEP","enc":"A256CBC-HS512","cty":"JWT"}') . '.' . cp_b64u('cek') . '.' . cp_b64u('iv') . '.' . cp_b64u($inner) . '.' . cp_b64u('tag');
}
// Decrypter STUB: restituisce la parte "ciphertext" in chiaro. Nessuna crittografia.
$CP_DECRYPTER = static function (string $jwe): string {
    $p = explode('.', $jwe);
    if (count($p) !== 5) { throw new RuntimeException('stub-decrypt-failure'); }
    return cp_b64u_dec($p[3]);
};
function cp_with(array $base, array $changes): array {
    foreach ($changes as $k => $v) {
        if ($v === null) { unset($base[$k]); } else { $base[$k] = $v; }
    }
    return $base;
}

// --- Chiavi sintetiche generate a runtime ---
$OP = RSA::createKey(2048);
$ALIEN = RSA::createKey(2048);
$raw = $OP->getPublicKey()->toString('Raw');
$GLOBALS['cp_jwks_body'] = cp_json(['keys' => [['kty' => 'RSA', 'kid' => CP_KID, 'use' => 'sig', 'alg' => 'RS256',
    'n' => cp_b64u($raw['n']->toBytes()), 'e' => cp_b64u($raw['e']->toBytes())]]]);

$NOW = time();
$SUB = 'cp-pairwise-3f2e1d0c-4b5a-4968-8776-a5b4c3d2e1f0';
$OTHER_SUB = 'cp-pairwise-ALTRO-1111-2222-3333-444455556666';
$PROTOCOL = ['iss', 'aud', 'exp', 'iat', 'nonce', 'acr', 'auth_time'];

// ID Token validato: claim di protocollo di riferimento.
$ID = [
    'iss' => CP_ISSUER, 'sub' => $SUB, 'aud' => CP_CLIENT_ID, 'exp' => $NOW + 300, 'iat' => $NOW - 30,
    'nonce' => 'NONCE-idt', 'acr' => 'https://www.spid.gov.it/SpidL2', 'auth_time' => $NOW - 40,
];
$ATTRS = [
    'given_name' => 'Ugo', 'family_name' => 'Binder',
    'https://attributes.eid.gov.it/fiscal_number' => 'TINIT-BNDUGO80A01H501Z',
    'phone_number' => '+390000000001',
];
// UserInfo valida per H-UI-3 (iss uguale, aud array con client_id, exp/iat validi e propri, sub identico),
// con nonce/acr/auth_time DIVERSI dall'ID Token.
$UI = [
    'iss' => CP_ISSUER, 'sub' => $SUB, 'aud' => [CP_CLIENT_ID, 'https://altro-rp.example.test'],
    'exp' => $NOW + 600, 'iat' => $NOW - 5,
    'nonce' => 'NONCE-userinfo', 'acr' => 'https://www.spid.gov.it/SpidL1', 'auth_time' => $NOW - 7,
] + $ATTRS;

$logger = new CP_Logger('TEST');
$validator = new CP_TokenValidator($logger);
$validator->now = $NOW;
$oidc = new WP_SPID_CIE_OIDC_OidcClient(new WP_SPID_CIE_OIDC_PkceService(), new CP_StateStore(), $validator, $logger);
$PROVIDER = [
    'provider' => 'cie', 'client_id' => CP_CLIENT_ID,
    'redirect_uri' => 'https://sp.example.test/?oidc_action=callback&provider=cie',
    'issuer' => CP_ISSUER, 'token_endpoint' => 'https://op.example.test/token',
    'userinfo_endpoint' => CP_USERINFO_URL, 'jwks_uri' => CP_JWKS_URL,
];
$REQUEST = ['state' => 'STATE-cp', 'code' => 'CODE-SEGRETO-cp', 'correlation_id' => 'corr-cp'];

$run = static function (array $idPayload, string $userInfoBody) use ($oidc, $validator, $logger, $PROVIDER, $REQUEST, $CP_DECRYPTER) {
    $validator->payload = $idPayload;
    $logger->lines = [];
    $GLOBALS['cp_userinfo_body'] = $userInfoBody;
    return $oidc->handleCallback($REQUEST, $PROVIDER, null, $CP_DECRYPTER);
};
$lastReason = static function () use ($logger): ?string {
    foreach (array_reverse($logger->lines) as $line) {
        if (preg_match('/"reason":"([a-z_]+)"/', $line, $m)) { return $m[1]; }
    }
    return null;
};
$isCode = static function ($res, string $code): bool { return $res instanceof WP_Error && $res->get_error_code() === $code; };
// Gli attributi utente arrivano dalla UserInfo, invariati.
$attrsFromUserInfo = static function ($res, string $label) use ($ATTRS): void {
    foreach ($ATTRS as $k => $v) {
        cp_check(is_array($res) && array_key_exists($k, $res['claims']) && $res['claims'][$k] === $v, "$label: l'attributo utente '$k' deve venire dalla UserInfo.");
    }
};
// Valore che public assegna a last_id_token_acr (public/class-wp-spid-cie-public.php, callback CIE).
$lastIdTokenAcr = static function (array $claims): string { return isset($claims['acr']) ? (string) $claims['acr'] : ''; };

// ===================== P1. UserInfo verificata con claim di protocollo diversi =====================
$res = $run($ID, cp_jwe(cp_jws($UI, $OP)));
cp_check(is_array($res) && isset($res['claims']), 'P1: la UserInfo verificata deve essere accettata (contratto H-UI-3 rispettato).');
$claims = is_array($res) ? $res['claims'] : [];
foreach ($PROTOCOL as $k) {
    cp_check(array_key_exists($k, $claims) && $claims[$k] === $ID[$k], "P1: il claim di protocollo '$k' deve venire dall'ID Token, non dalla UserInfo.");
}
cp_check(($claims['sub'] ?? null) === $SUB, 'P1: sub dall\'ID Token (ripristino H-UI-1).');
$attrsFromUserInfo($res, 'P1');
cp_check($logger->lines === [], 'P1: nessun log sul percorso di successo (nessun nuovo log introdotto).');

// ===================== P2. Claim di protocollo assenti nell'ID Token: la UserInfo non li introduce ===========
foreach ([['P2 [auth_time]', 'auth_time'], ['P2b [acr]', 'acr']] as [$label, $k]) {
    $res = $run(cp_with($ID, [$k => null]), cp_jwe(cp_jws($UI, $OP)));
    cp_check(is_array($res) && isset($res['claims']), "$label: la UserInfo verificata deve essere accettata.");
    $claims = is_array($res) ? $res['claims'] : [];
    cp_check(!array_key_exists($k, $claims), "$label: '$k' assente nell'ID Token non deve comparire nei claim finali.");
    foreach (array_diff($PROTOCOL, [$k]) as $other) {
        cp_check(array_key_exists($other, $claims) && $claims[$other] === $ID[$other], "$label: '$other' deve venire dall'ID Token.");
    }
    $attrsFromUserInfo($res, $label);
    cp_check($logger->lines === [], "$label: nessun log sul percorso di successo.");
}

// ===================== P3. acr verso last_id_token_acr / _spidcie_last_acr =====================
$res = $run($ID, cp_jwe(cp_jws($UI, $OP)));
$claims = is_array($res) ? $res['claims'] : [];
cp_check(($claims['acr'] ?? null) === $ID['acr'], 'P3: $claims[\'acr\'] deve essere l\'acr validato dell\'ID Token.');
cp_check($lastIdTokenAcr($claims) === 'https://www.spid.gov.it/SpidL2', 'P3: last_id_token_acr (-> _spidcie_last_acr) deve valere l\'acr dell\'ID Token.');
cp_check($lastIdTokenAcr($claims) !== $UI['acr'], 'P3: l\'acr della UserInfo non deve arrivare a last_id_token_acr.');
// Traccia statica: in public last_id_token_acr e' letto da $claims['acr'], con $claims = $result['claims'].
$pub = (string) file_get_contents(__DIR__ . '/../public/class-wp-spid-cie-public.php');
$pClaims = strpos($pub, "\$claims = \$result['claims'];");
$pAcr = $pClaims === false ? false : strpos($pub, "\$provider_config['last_id_token_acr'] = isset(\$claims['acr']) ? (string) \$claims['acr'] : '';", $pClaims);
cp_check($pClaims !== false && $pAcr !== false, 'P3: in public last_id_token_acr deve derivare da $claims[\'acr\'] dei claim di handleCallback.');

// ===================== R1. Regressione H-UI-1: sub discorde rifiutato =====================
$res = $run($ID, cp_jwe(cp_jws(cp_with($UI, ['sub' => $OTHER_SUB]), $OP)));
cp_check($isCode($res, 'oidc_userinfo_subject_invalid') && !is_array($res), 'R1: sub discorde -> oidc_userinfo_subject_invalid, nessun claim.');
cp_check($lastReason() === 'mismatch', "R1: atteso motivo di log 'mismatch'.");
$res = $run($ID, cp_jwe(cp_jws(cp_with($UI, ['sub' => null]), $OP)));
cp_check($isCode($res, 'oidc_userinfo_subject_invalid') && $lastReason() === 'missing', 'R1: sub assente nella UserInfo -> rifiuto con motivo missing.');

// ===================== R2. Regressione H-UI-3: rifiuto PRIMA dell'assemblaggio =====================
$good = cp_jws($UI, $OP);
[$gh, , $gs] = explode('.', $good);
foreach ([
    ['R2 [firma estranea]', cp_jws($UI, $ALIEN), 'oidc_userinfo_signature_invalid', 'bad_signature'],
    ['R2 [payload alterato]', $gh . '.' . cp_b64u(cp_json(cp_with($UI, ['acr' => 'https://www.spid.gov.it/SpidL3']))) . '.' . $gs,'oidc_userinfo_signature_invalid', 'bad_signature'],
    ['R2 [iss diverso]', cp_jws(cp_with($UI, ['iss' => 'https://altro-op.example.test']), $OP), 'oidc_userinfo_claims_invalid', 'iss_mismatch'],
    ['R2 [aud senza client_id]', cp_jws(cp_with($UI, ['aud' => ['https://altro-rp.example.test']]), $OP), 'oidc_userinfo_claims_invalid', 'aud_mismatch'],
    ['R2 [scaduta]', cp_jws(cp_with($UI, ['exp' => $NOW - 3600]), $OP), 'oidc_userinfo_claims_invalid', 'expired'],
] as [$label, $inner, $code, $reason]) {
    $res = $run($ID, cp_jwe($inner));
    cp_check($isCode($res, $code) && !is_array($res), "$label: atteso WP_Error $code, nessun claim assemblato.");
    cp_check($lastReason() === $reason, "$label: atteso motivo di log '$reason'.");
}

// ===================== C1. Nessun claim di protocollo della UserInfo sopravvive; gli attributi si' ========
$res = $run($ID, cp_jwe(cp_jws($UI, $OP)));
$claims = is_array($res) ? $res['claims'] : [];
foreach ($PROTOCOL as $k) {
    $survived = array_key_exists($k, $claims) && $claims[$k] === $UI[$k] && $UI[$k] !== $ID[$k];
    cp_check(!$survived, "C1: il valore UserInfo di '$k' non deve sopravvivere al merge.");
}
$attrsFromUserInfo($res, 'C1');
cp_check(array_keys(array_diff_key($claims, $ID)) === array_keys($ATTRS), 'C1: oltre ai claim dell\'ID Token, dalla UserInfo arrivano esattamente gli attributi utente.');

// ===================== Esito =====================
fwrite(STDOUT, "cie-userinfo-claim-precedence: $CP_TOTAL verifiche, " . count($CP_FAILED) . " fallite\n");
if ($CP_FAILED !== []) {
    foreach (array_values(array_unique($CP_FAILED)) as $msg) { fwrite(STDERR, 'FAIL ' . $msg . "\n"); }
    exit(1);
}
wp_spid_cie_test_ok('cie-userinfo-claim-precedence');
