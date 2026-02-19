<?php
namespace App\Security;

class PasswordRequirements
{
    public int $length = 16;
    public bool $upper = true;
    public bool $lower = true;
    public bool $digits = true;
    public bool $symbols = false; // API default
    public bool $avoidAmbiguous = true;
    public string $exclude = '';
    public bool $requireEach = true;

    /** Patrones opcionales */
    public array $requirePattern = [];
    public array $forbidPattern  = [];

    public static function builder(): self
    {
        return new self();
    }

    public function setLength(int $length): self { $this->length = $length; return $this; }
    public function includeUppercase(bool $v): self { $this->upper = $v; return $this; }
    public function includeLowercase(bool $v): self { $this->lower = $v; return $this; }
    public function includeNumbers(bool $v): self { $this->digits = $v; return $this; }
    public function includeSymbols(bool $v): self { $this->symbols = $v; return $this; }
    public function excludeAmbiguous(bool $v): self { $this->avoidAmbiguous = $v; return $this; }
    public function excludeCharacters(string $s): self { $this->exclude = $s; return $this; }
    public function requireEachCategory(bool $v): self { $this->requireEach = $v; return $this; }
    public function setRequirePattern(array $a): self { $this->requirePattern = $a; return $this; }
    public function setForbidPattern(array $a): self { $this->forbidPattern = $a; return $this; }

    public function toGeneratorOpts(): array
    {
        return [
            'upper'           => $this->upper,
            'lower'           => $this->lower,
            'digits'          => $this->digits,
            'symbols'         => $this->symbols,
            'avoid_ambiguous' => $this->avoidAmbiguous,
            'exclude'         => $this->exclude,
            'require_each'    => $this->requireEach,
        ];
    }

    public function categories(): array
    {
        return [
            'uppercase' => $this->upper,
            'lowercase' => $this->lower,
            'numbers'   => $this->digits,
            'symbols'   => $this->symbols,
        ];
    }
}
