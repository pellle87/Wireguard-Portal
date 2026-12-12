<?php
declare(strict_types=1);

/**
 * Renders a QR code as a data: URI (SVG) using the qrencode binary.
 * Data is passed on stdin, never on the command line.
 */
function qr_data_uri(string $text): ?string
{
    $binary = qr_binary();

    if ($binary === null) {
        return null;
    }

    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];

    $process = proc_open([$binary, '-t', 'SVG', '-l', 'M', '-m', '2', '-o', '-'], $descriptors, $pipes);

    if (!is_resource($process)) {
        return null;
    }

    fwrite($pipes[0], $text);
    fclose($pipes[0]);

    $svg = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    fclose($pipes[2]);

    $exitCode = proc_close($process);

    if ($exitCode !== 0 || $svg === false || !str_contains($svg, '<svg')) {
        return null;
    }

    return 'data:image/svg+xml;base64,' . base64_encode($svg);
}

function qr_binary(): ?string
{
    foreach (['/usr/bin/qrencode', '/usr/local/bin/qrencode'] as $candidate) {
        if (is_executable($candidate)) {
            return $candidate;
        }
    }

    return null;
}
