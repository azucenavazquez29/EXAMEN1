<?php
namespace App\Security;

use InvalidArgumentException;

class SecurePasswordGenerator
{
    /** Caracteres ambiguos a excluir cuando excludeAmbiguous = true */
    private const AMBIGUOUS = 'Il1O0o';

    /** Conjuntos base */
    private const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    private const LOWER = 'abcdefghijklmnopqrstuvwxyz';
    private const DIGITS = '0123456789';
    // Símbolos comunes; ajusta a tu política
    private const SYMBOLS = '!@#$%^&*()-_=+[]{}\\;:,.<>?';

    /** Wrapper para random_int */
    private static function secureRandomIntBetween(int $min, int $max): int
    {
        return random_int($min, $max);
    }

    /** Fisher–Yates con random_int */
    private static function shuffleSecure(string $str): string
    {
        $arr = preg_split('//u', $str, -1, PREG_SPLIT_NO_EMPTY);
        $n = count($arr);
        for ($i = $n - 1; $i > 0; $i--) {
            $j = self::secureRandomIntBetween(0, $i);
            $tmp = $arr[$i];
            $arr[$i] = $arr[$j];
            $arr[$j] = $tmp;
        }
        return implode('', $arr);
    }

    /**
     * Genera una contraseña según requisitos
     */
    public static function generate(int $length, array $opts): string
    {
        if ($length < 1) {
            throw new InvalidArgumentException("La longitud debe ser >= 1");
        }

        // Opciones por defecto (coherentes con el archivo original)
        $opts = array_merge([
            'upper'           => true,
            'lower'           => true,
            'digits'          => true,
            'symbols'         => true,
            'avoid_ambiguous' => true,
            'exclude'         => '',
            'require_each'    => true,
        ], $opts);

        $sets = [];
        if (!empty($opts['upper']))  $sets['upper']  = self::UPPER;
        if (!empty($opts['lower']))  $sets['lower']  = self::LOWER;
        if (!empty($opts['digits'])) $sets['digits'] = self::DIGITS;
        if (!empty($opts['symbols']))$sets['symbols']= self::SYMBOLS;

        if (empty($sets)) {
            throw new InvalidArgumentException("Debe activarse al menos una categoría (upper/lower/digits/symbols).");
        }

        // Exclusiones
        $excludeChars = (string)($opts['exclude'] ?? '');
        if (!empty($opts['avoid_ambiguous'])) {
            $excludeChars .= self::AMBIGUOUS;
        }
        $excludeArr = array_unique(preg_split('//u', $excludeChars, -1, PREG_SPLIT_NO_EMPTY));
        $excludeMap = array_flip($excludeArr);

        // Filtrar sets
        foreach ($sets as $k => $chars) {
            $arr = preg_split('//u', $chars, -1, PREG_SPLIT_NO_EMPTY);
            $filtered = array_values(array_filter($arr, function ($c) use ($excludeMap) {
                return !isset($excludeMap[$c]);
            }));
            if (empty($filtered)) {
                throw new InvalidArgumentException("Después de aplicar exclusiones, la categoría '{$k}' no tiene caracteres disponibles.");
            }
            $sets[$k] = implode('', $filtered);
        }

        $pool = implode('', array_values($sets));
        if ($pool === '') {
            throw new InvalidArgumentException("No hay caracteres disponibles para generar la contraseña (pool vacío).");
        }

        $passwordChars = [];

        // Garantizar al menos uno de cada categoría seleccionada
        if (!empty($opts['require_each'])) {
            foreach ($sets as $chars) {
                $idx = self::secureRandomIntBetween(0, strlen($chars) - 1);
                $passwordChars[] = $chars[$idx];
            }
        }

        // Rellenar el resto
        $needed = $length - count($passwordChars);
        for ($i = 0; $i < $needed; $i++) {
            $idx = self::secureRandomIntBetween(0, strlen($pool) - 1);
            $passwordChars[] = $pool[$idx];
        }

        // Mezclar y devolver
        $password = implode('', $passwordChars);
        return self::shuffleSecure($password);
    }

    /**
     * Genera múltiples contraseñas
     */
    public static function generateBatch(int $count, int $length, array $opts): array
    {
        if ($count < 1) {
            throw new InvalidArgumentException("El número de contraseñas (count) debe ser >= 1");
        }
        $out = [];
        for ($i = 0; $i < $count; $i++) {
            $out[] = self::generate($length, $opts);
        }
        return $out;
    }
}
