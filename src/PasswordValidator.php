<?php
namespace App\Security;

class PasswordValidator
{
    public static function validate(string $password, PasswordRequirements $req): array
    {
        $issues = [];

        // Longitud
        $len = mb_strlen($password, '8bit');
        if ($len < max(4, $req->length ?? 0, 0)) {
            $issues[] = "Longitud insuficiente (min {$req->length}).";
        }
        if ($len > 128) {
            $issues[] = "Longitud excede el máximo (128).";
        }

        // Categorías
        if ($req->upper && !preg_match('/[A-Z]/', $password)) $issues[] = "Falta mayúscula.";
        if ($req->lower && !preg_match('/[a-z]/', $password)) $issues[] = "Falta minúscula.";
        if ($req->digits && !preg_match('/[0-9]/', $password)) $issues[] = "Falta dígito.";
        if ($req->symbols && !preg_match('/[^A-Za-z0-9]/', $password)) $issues[] = "Falta símbolo.";

        // Ambiguos / exclusiones
        if ($req->avoidAmbiguous && preg_match('/[Il1O0o]/', $password)) {
            $issues[] = "Contiene caracteres ambiguos.";
        }
        if (!empty($req->exclude)) {
            $chars = preg_split('//u', $req->exclude, -1, PREG_SPLIT_NO_EMPTY);
            $pattern = '/[' . preg_quote(implode('', $chars), '/') . ']/';
            if (preg_match($pattern, $password)) {
                $issues[] = "Contiene caracteres excluidos.";
            }
        }

        // Patrones
        foreach ($req->requirePattern as $rx) {
            if (@preg_match("/{$rx}/", '') === false) {
                $issues[] = "Regex inválido en requirePattern: {$rx}";
            } elseif (!preg_match("/{$rx}/", $password)) {
                $issues[] = "No cumple patrón requerido: {$rx}";
            }
        }
        foreach ($req->forbidPattern as $rx) {
            if (@preg_match("/{$rx}/", '') === false) {
                $issues[] = "Regex inválido en forbidPattern: {$rx}";
            } elseif (preg_match("/{$rx}/", $password)) {
                $issues[] = "Cumple patrón prohibido: {$rx}";
            }
        }

        // Score (0–5)
        $score = 0;
        $score += ($len >= 12) ? 1 : 0;
        $score += preg_match('/[A-Z]/', $password) ? 1 : 0;
        $score += preg_match('/[a-z]/', $password) ? 1 : 0;
        $score += preg_match('/[0-9]/', $password) ? 1 : 0;
        $score += preg_match('/[^A-Za-z0-9]/', $password) ? 1 : 0;

        return [
            'valid'  => empty($issues),
            'score'  => $score,
            'issues' => $issues
        ];
    }
}
