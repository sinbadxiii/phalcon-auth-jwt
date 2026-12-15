<?php

declare(strict_types=1);

namespace Sinbadxiii\PhalconAuthJWT\Providers\JWT;

use Exception;
use Phalcon\Encryption\Security\JWT\Token\Parser;
use Phalcon\Encryption\Security\JWT\Signer\Hmac;
use Phalcon\Encryption\Security\JWT\Validator;
use Sinbadxiii\PhalconAuthJWT\Claims\Audience;
use Sinbadxiii\PhalconAuthJWT\Claims\Custom;
use Sinbadxiii\PhalconAuthJWT\Claims\Expiration;
use Sinbadxiii\PhalconAuthJWT\Claims\IssuedAt;
use Sinbadxiii\PhalconAuthJWT\Claims\Issuer;
use Sinbadxiii\PhalconAuthJWT\Claims\JwtId;
use Sinbadxiii\PhalconAuthJWT\Claims\NotBefore;
use Sinbadxiii\PhalconAuthJWT\Claims\Subject;
use Sinbadxiii\PhalconAuthJWT\Exceptions\JWTException;
use Sinbadxiii\PhalconAuthJWT\Exceptions\TokenInvalidException;
use Phalcon\Encryption\Security\JWT\Builder;

class Phalcon extends AbstractProvider
{
    /**
     * Builder injected via constructor (mainly for tests). When null a fresh
     * builder is created for every token, so claims never leak between tokens.
     */
    protected ?Builder $builder;
    protected Parser $parser;
    protected Hmac $signer;

    public function __construct(
        string $secret,
        string $algo,
        array $keys,
        $builder = null,
        $parser = null,
    ) {
        parent::__construct($secret, $algo, $keys);

        $this->signer = $this->getSigner();
        $this->builder = $builder;

        $this->builder?->setPassphrase($secret);

        $this->parser = $parser ?? new Parser();
    }

    /**
     * Algorithms that this provider supports.
     *
     * @var array
     */
    protected $algorithms = [
        'HS512' => 'sha512',
        'HS384' => 'sha384',
        'HS256' => 'sha256'
    ];

    protected function newBuilder(): Builder
    {
        return $this->builder ?? (new Builder($this->signer))->setPassphrase($this->secret);
    }

    public function encode(array $payload): string
    {
        $builder = $this->newBuilder();

        if (!empty($payload[Audience::NAME])) {
            $builder->setAudience($payload[Audience::NAME]);
        }

        $builder->setExpirationTime($payload[Expiration::NAME])
            ->setIssuer((string)$payload[Issuer::NAME])
            ->setIssuedAt($payload[IssuedAt::NAME])
            ->setId($payload[JwtId::NAME]);

        if (!empty($payload[NotBefore::NAME])) {
            $builder->setNotBefore($payload[NotBefore::NAME]);
        }

        $builder->setSubject((string)$payload[Subject::NAME]);

        foreach ($this->extraClaims($payload) as $name => $value) {
            $builder->addClaim($name, $value);
        }

        $tokenObject = $builder->getToken();

        return $tokenObject->getToken();
    }

    public function decode(string $token): array
    {
        try {
            $jwtToken = $this->parser->parse($token);
        } catch (Exception $e) {
            throw new TokenInvalidException(
                'Could not decode token: '.$e->getMessage(),
                $e->getCode(),
                $e
            );
        }

        $validator = new Validator($jwtToken);

        if (!$validator->validateSignature($this->getSigner(), $this->getSecret())) {
            throw new TokenInvalidException('Token Signature could not be verified.');
        }

        $claims = $jwtToken->getClaims();

        return $claims->getPayload();
    }

    protected function getSigner(): Hmac
    {
        if (! isset($this->algorithms[$this->algo])) {
            throw new JWTException('The given algorithm could not be found');
        }

        return new Hmac($this->algorithms[$this->algo]);
    }

    protected function isAsymmetric(): bool
    {
        return false;
    }
}