<?php
require_once __DIR__ . '/../src/SecurePasswordGenerator.php';
require_once __DIR__ . '/../src/PasswordRequirements.php';
require_once __DIR__ . '/../src/PasswordValidator.php';

use App\Security\SecurePasswordGenerator;
use App\Security\PasswordRequirements;
use App\Security\PasswordValidator;

header('Content-Type: application/json; charset=utf-8');

function json_response(int $code, $data) {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function bad_request($message, $details = []) {
    json_response(400, ['error' => ['code' => 'invalid_parameter', 'message' => $message, 'details' => $details]]);
}
function unprocessable($message, $details = []) {
    json_response(422, ['error' => ['code' => 'unprocessable', 'message' => $message, 'details' => $details]]);
}
function internal_error($message = 'Error interno') {
    json_response(500, ['error' => ['code' => 'internal_error', 'message' => $message]]);
}

function get_json_body(): array {
    $raw = file_get_contents('php://input');
    if (!$raw) return [];
    $data = json_decode($raw, true);
    return is_array($data) ? $data : [];
}

function bval($v, $default = false) {
    if (is_bool($v)) return $v;
    if (is_string($v)) return strtolower($v) === 'true';
    if (is_numeric($v)) return (int)$v === 1;
    return $default;
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path   = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);

try {
    if ($method === 'GET' && $path === '/api/password') {
        $q = $_GET;
        $length = isset($q['length']) ? (int)$q['length'] : 16;
        if ($length < 4 || $length > 128) {
            bad_request('length debe estar entre 4 y 128', ['param' => 'length']);
        }

        $req = PasswordRequirements::builder()
            ->setLength($length)
            ->includeUppercase(bval($q['includeUppercase'] ?? 'true', true))
            ->includeLowercase(bval($q['includeLowercase'] ?? 'true', true))
            ->includeNumbers(bval($q['includeNumbers'] ?? 'true', true))
            ->includeSymbols(bval($q['includeSymbols'] ?? 'false', false))
            ->excludeAmbiguous(bval($q['excludeAmbiguous'] ?? 'true', true))
            ->excludeCharacters((string)($q['excludeCharacters'] ?? ''))
            ->requireEachCategory(bval($q['requireEachCategory'] ?? 'true', true));

        $req->setRequirePattern(isset($q['requirePattern']) ? (array)$q['requirePattern'] : []);
        $req->setForbidPattern(isset($q['forbidPattern']) ? (array)$q['forbidPattern'] : []);

        $cats = $req->categories();
        if (!($cats['uppercase'] || $cats['lowercase'] || $cats['numbers'] || $cats['symbols'])) {
            unprocessable('Debe habilitar al menos una categoría.');
        }

        try {
            $password = SecurePasswordGenerator::generate($req->length, $req->toGeneratorOpts());
        } catch (\InvalidArgumentException $ex) {
            unprocessable($ex->getMessage());
        }

        json_response(200, [
            'password' => $password,
            'meta' => [
                'length' => $req->length,
                'categories' => $req->categories(),
                'excludeAmbiguous' => $req->avoidAmbiguous,
                'excludeCharacters' => $req->exclude,
                'requireEachCategory' => $req->requireEach,
            ]
        ]);
    }

    if ($method === 'POST' && $path === '/api/passwords') {
        $b = get_json_body();

        $count  = isset($b['count']) ? (int)$b['count'] : 5;
        if ($count < 1 || $count > 100) {
            bad_request('count debe estar entre 1 y 100', ['param' => 'count']);
        }

        $length = isset($b['length']) ? (int)$b['length'] : 16;
        if ($length < 4 || $length > 128) {
            bad_request('length debe estar entre 4 y 128', ['param' => 'length']);
        }

        $req = PasswordRequirements::builder()
            ->setLength($length)
            ->includeUppercase(bval($b['includeUppercase'] ?? true, true))
            ->includeLowercase(bval($b['includeLowercase'] ?? true, true))
            ->includeNumbers(bval($b['includeNumbers'] ?? true, true))
            ->includeSymbols(bval($b['includeSymbols'] ?? false, false))
            ->excludeAmbiguous(bval($b['excludeAmbiguous'] ?? true, true))
            ->excludeCharacters((string)($b['excludeCharacters'] ?? ''))
            ->requireEachCategory(bval($b['requireEachCategory'] ?? true, true))
            ->setRequirePattern(isset($b['requirePattern']) ? (array)$b['requirePattern'] : [])
            ->setForbidPattern(isset($b['forbidPattern']) ? (array)$b['forbidPattern'] : []);

        $cats = $req->categories();
        if (!($cats['uppercase'] || $cats['lowercase'] || $cats['numbers'] || $cats['symbols'])) {
            unprocessable('Debe habilitar al menos una categoría.');
        }

        try {
            $list = SecurePasswordGenerator::generateBatch($count, $req->length, $req->toGeneratorOpts());
        } catch (\InvalidArgumentException $ex) {
            unprocessable($ex->getMessage());
        }

        json_response(201, [
            'passwords' => $list,
            'meta' => [
                'count' => $count,
                'length' => $req->length,
                'categories' => $req->categories(),
                'excludeAmbiguous' => $req->avoidAmbiguous,
                'excludeCharacters' => $req->exclude,
                'requireEachCategory' => $req->requireEach,
            ]
        ]);
    }

    if ($method === 'POST' && $path === '/api/password/validate') {
        $b = get_json_body();
        if (!isset($b['password'])) {
            bad_request('Se requiere el campo "password"');
        }

        $r = $b['requirements'] ?? [];

        $minLength = isset($r['minLength']) ? (int)$r['minLength'] : 4;
        $maxLength = isset($r['maxLength']) ? (int)$r['maxLength'] : 128;
        if ($minLength < 4 || $minLength > 128) {
            bad_request('minLength debe estar entre 4 y 128', ['param' => 'minLength']);
        }
        if ($maxLength < 4 || $maxLength > 128 || $maxLength < $minLength) {
            bad_request('maxLength inválido', ['param' => 'maxLength']);
        }

        $req = PasswordRequirements::builder()
            ->setLength($minLength)
            ->includeUppercase(bval($r['requireUppercase'] ?? false, false))
            ->includeLowercase(bval($r['requireLowercase'] ?? false, false))
            ->includeNumbers(bval($r['requireNumbers'] ?? false, false))
            ->includeSymbols(bval($r['requireSymbols'] ?? false, false))
            ->excludeAmbiguous(bval($r['excludeAmbiguous'] ?? false, false))
            ->excludeCharacters((string)($r['excludeCharacters'] ?? ''))
            ->setRequirePattern(isset($r['requirePattern']) ? (array)$r['requirePattern'] : [])
            ->setForbidPattern(isset($r['forbidPattern']) ? (array)$r['forbidPattern'] : []);

        $result = PasswordValidator::validate((string)$b['password'], $req);

        if (mb_strlen((string)$b['password'], '8bit') > $maxLength) {
            $result['valid'] = false;
            $result['issues'][] = "Longitud excede el máximo ({$maxLength}).";
        }

        json_response(200, $result);
    }

    json_response(404, ['error' => ['code' => 'not_found', 'message' => 'Ruta no encontrada']]);

} catch (\Throwable $e) {
    internal_error($e->getMessage());
}
