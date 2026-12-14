<?php
/**
 * Regression checks for the advisories fixed in the O3-Shop Smarty 2.6 fork
 * (o3-shop/o3-shop#289). Run: php tests/security-regressions.php
 * Exits non-zero on the first failing check.
 */

ini_set('zend.assertions', '1');
ini_set('assert.exception', '1');

require __DIR__ . '/../libs/Smarty.class.php';

$dir = sys_get_temp_dir() . '/smarty-regressions-' . getmypid();
@mkdir($dir . '/c', 0777, true);

// Smarty 2.6 has no string resource: register one.
function smarty_resource_string_source($name, &$source, &$smarty) { $source = $name; return true; }
function smarty_resource_string_timestamp($name, &$ts, &$smarty) { $ts = time(); return true; }
function smarty_resource_string_secure($name, &$smarty) { return true; }
function smarty_resource_string_trusted($name, &$smarty) { return true; }

$checks = 0;
function check(bool $ok, string $what): void
{
    global $checks;
    $checks++;
    if (!$ok) {
        fwrite(STDERR, "FAIL: $what\n");
        exit(1);
    }
}

$r = static function (string $tpl, bool $secure = false, array $vars = []): string {
    global $dir;
    $smarty = new Smarty();
    $smarty->compile_dir = $dir . '/c';
    $smarty->security = $secure;
    $smarty->register_resource('string', [
        'smarty_resource_string_source',
        'smarty_resource_string_timestamp',
        'smarty_resource_string_secure',
        'smarty_resource_string_trusted',
    ]);
    $smarty->assign($vars);
    set_error_handler(static function () {
        return true;
    });
    try {
        return $smarty->fetch('string:' . $tpl);
    } finally {
        restore_error_handler();
    }
};

// CVE-2021-29454: {math} must not run octal-escaped function names.
$out = $r('{math equation=\'("\163\171\163\164\145\155")("\151\144")\'}', true);
check(strpos($out, 'uid=') === false, 'math octal escape must not execute system("id")');

// Legitimate equations from the O3 themes still work.
check($r('{math equation="a+b+c+d" a=1 b=2 c=3 d=4}') === '10', 'math a+b+c+d');
check($r('{math equation="x / y" x=12 y=4}') === '3', 'math x / y with spaces');
check($r("{math equation='x-y' x=5 y=1}") === '4', 'math single-quoted x-y');

// CVE-2018-25047: {mailto} text/address cannot break out.
$out = $r('{mailto address="a@b.c" text="x\');alert(1);//" encode="javascript"}');
check(strpos($out, 'eval(') === false, 'mailto javascript must not use eval');
$decoded = urldecode(preg_replace('/.*unescape\(\'(.*)\'\).*/s', '$1', $out));
check(strpos($decoded, "x');alert(1)") === false, 'mailto javascript text is HTML-escaped');
$out = $r('{mailto address="a@b.c" text="<img src=x onerror=alert(1)>"}');
check(strpos($out, '<img') === false, 'mailto plain text is HTML-escaped');
check($r('{mailto address="a@b.c" text="Ask us"}') === '<a href="mailto:a@b.c" >Ask us</a>', 'mailto plain link unchanged');

// CVE-2023-28447: escape:javascript breaks up script tags and template literals.
$out = $r('{$v|escape:javascript}', false, ['v' => '<!--<script>`${x}`']);
check(strpos($out, '<script') === false && strpos($out, '<!--') === false, 'escape:javascript breaks <script and <!--');
check(strpos($out, '`') === false || strpos($out, '\\`') !== false, 'escape:javascript escapes backticks');
check(strpos($out, '\\$\\{') !== false, 'escape:javascript escapes ${');

// CVE-2009-5054: compiled files respect the umask.
$old = umask(0077);
$smarty = new Smarty();
$smarty->compile_dir = $dir . '/c';
$file = $dir . '/c/umask-check.php';
require_once SMARTY_CORE_DIR . 'core.write_file.php';
smarty_core_write_file(['filename' => $file, 'contents' => 'x', 'create_dirs' => false], $smarty);
umask($old);
clearstatcache();
check((fileperms($file) & 0777) === 0600, 'write_file applies umask 0077 (expected 0600)');

// GHSA-966m-5mq6-5q48: {html_options} name, {html_select_date}/{html_select_time}
// prefix and field_array reach the <select> tag unescaped.
$evil = 'x"><script>alert(1)</script>';
$out = $r('{html_options name=$e options=$o}', false, ['e' => $evil, 'o' => ['a' => 'A']]);
check(strpos($out, '<script') === false, 'html_options name is HTML-escaped');
check(strpos($r('{html_options name="country" options=$o}', false, ['o' => ['a' => 'A']]), '<select name="country">') === 0, 'html_options plain name unchanged');
foreach (['prefix', 'field_array'] as $param) {
    $out = $r('{html_select_date ' . $param . '=$e}', false, ['e' => $evil]);
    check(strpos($out, '<script') === false, "html_select_date $param is HTML-escaped");
    $out = $r('{html_select_time ' . $param . '=$e}', false, ['e' => $evil]);
    check(strpos($out, '<script') === false, "html_select_time $param is HTML-escaped");
}
check(strpos($r('{html_select_date prefix="Birth_"}'), 'name="Birth_Month"') !== false, 'html_select_date plain prefix unchanged');

// GHSA-x8f6-7h7x-vqq8 (2.6 variant): in security mode {html_image} read the file,
// or fetched a URL, before its secure-dir check, and only warned afterwards.
$png = $dir . '/outside.png';
file_put_contents($png, base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII='));
check(strpos($r('{html_image file=$f}', true, ['f' => $png]), '<img') === false, 'html_image refuses a file outside the secure dirs in security mode');
check(strpos($r('{html_image file=$f}', false, ['f' => $png]), 'width="1"') !== false, 'html_image without security still reads the size');

// Same plugins, named parameters outside the advisory's six (review of o3-shop/smarty#3).
foreach (['month_size', 'day_size', 'year_size'] as $param) {
    $out = $r('{html_select_date ' . $param . '=$e}', false, ['e' => $evil]);
    check(strpos($out, '<script') === false, "html_select_date $param is HTML-escaped");
}
foreach (['href', 'link', 'file', 'path_prefix', 'width', 'height'] as $param) {
    $params = ['file' => 'x.png', 'width' => '1', 'height' => '1'];
    $params[$param] = $evil;
    $tpl = '{html_image';
    foreach ($params as $k => $v) {
        $tpl .= ' ' . $k . '=$' . $k;
    }
    $out = $r($tpl . '}', false, $params);
    check(strpos($out, '<script') === false, "html_image $param is HTML-escaped");
}
check(strpos($r('{html_image file="/a.png" width=2 height=3 href="/x?a=1&b=2"}'), '<a href="/x?a=1&amp;b=2"><img src="') === 0, 'html_image plain link and size still render');

echo "OK ($checks checks)\n";
