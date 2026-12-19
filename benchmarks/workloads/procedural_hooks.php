<?php

// Procedural hook/filter workload (WordPress-like apply_filters + template helpers).

$GLOBALS['__hooks'] = [];

function wp_add_filter(string $tag, callable $fn): void {
    $GLOBALS['__hooks'][$tag][] = $fn;
}

function wp_apply_filters(string $tag, mixed $value): mixed {
    foreach ($GLOBALS['__hooks'][$tag] ?? [] as $fn) {
        $value = $fn($value);
    }
    return $value;
}

function wp_esc_html(string $s): string {
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

function wp_format_title(string $title): string {
    return trim(ucwords(strtolower($title)));
}

function wp_render_post(array $post): string {
    $title = wp_apply_filters('the_title', $post['title']);
    $body = wp_apply_filters('the_content', $post['body']);
    return '<article><h2>' . wp_esc_html($title) . '</h2><p>' . wp_esc_html($body) . '</p></article>';
}

wp_add_filter('the_title', 'wp_format_title');
wp_add_filter('the_title', fn(string $t): string => '[Post] ' . $t);
wp_add_filter('the_content', fn(string $c): string => trim($c));
wp_add_filter('the_content', fn(string $c): string => str_replace("\n", ' ', $c));

$posts = [];
for ($i = 0; $i < 40; $i++) {
    $posts[] = [
        'title' => "  sample procedural post #{$i}  ",
        'body'  => "  Line one for post {$i}\nLine two with <tags> & content.  ",
    ];
}

$t0 = hrtime(true);
$totalBytes = 0;
for ($r = 0; $r < 50; $r++) {
    $html = '';
    foreach ($posts as $p) {
        $html .= wp_render_post($p);
    }
    $totalBytes += strlen($html);
}
$t1 = hrtime(true);

if ($totalBytes <= 0) {
    exit(1);
}
printf("EXEC_MS=%.3f\n", ($t1 - $t0) / 1_000_000.0);
if (function_exists('inspector_status')) {
    $st = inspector_status();
    printf("INSP_EVENTS=%d INSP_DROPPED=%d INSP_SYMS=%d\n",
        $st['event_count'],
        $st['dropped_count'],
        $st['symbol_count']);
}
