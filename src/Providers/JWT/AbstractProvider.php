<?php

declare(strict_types=1);

namespace Sinbadxiii\PhalconAuthJWT\Providers\JWT;

use Phalcon\Support\Helper\Arr\Get;
use Sinbadxiii\PhalconAuthJWT\Claims;
use Sinbadxiii\PhalconAuthJWT\Factory;
use Sinbadxiii\PhalconAuthJWT\Options;
use Sinbadxiii\PhalconAuthJWT\Payload;
use Sinbadxiii\PhalconAuthJWT\Token;

abstract class AbstractProvider implements ProviderInterface
{
    /**
     * The secret.
     */
    protected string $secret;

    /**
     * The array of keys.
     */
    protected array $keys;

    /**
     * The used algorithm.
     */
    protected string $algo;

    /**
     * Constructor.
     */
    public function __construct(string $secret, string $algo, array $keys)
    {
        $this->secret = $secret;
        $this->algo = $algo;
        $this->keys = $keys;
    }

    /**
     * Get the decoded token as a Payload instance.
     */
    public function payload(Token $token, ?Options $options = null): Payload
    {
        return Factory::make($this->decode($token->get()), $options);
    }

    /**
     * Claims that are written to the token through dedicated builder methods
     * (or intentionally not written at all) and must not be added as extra claims.
     */
    protected array $reservedClaims = [
        Claims\Audience::NAME,
        Claims\Expiration::NAME,
        Claims\IssuedAt::NAME,
        Claims\Issuer::NAME,
        Claims\JwtId::NAME,
        Claims\NotBefore::NAME,
        Claims\Subject::NAME,
        Claims\HashedSubject::NAME,
        Claims\Custom::NAME,
    ];

    /**
     * Non-registered claims to add to the token: the subject's getJWTCustomClaims()
     * (stored under the "custom" key) plus any other top-level claims, e.g. ones
     * set via $auth->claims(['foo' => 'bar']) or restored from a decoded token
     * on refresh. Top-level claims win on name conflicts.
     */
    protected function extraClaims(array $payload): array
    {
        $custom = $payload[Claims\Custom::NAME] ?? [];

        return array_merge(
            is_array($custom) ? $custom : [],
            array_diff_key($payload, array_flip($this->reservedClaims))
        );
    }

    /**
     * Get an encoded Token instance.
     */
    public function token(Payload $payload): Token
    {
        return new Token($this->encode($payload->get()));
    }

    /**
     * Set the algorithm used to sign the token.
     */
    public function setAlgo(string $algo): self
    {
        $this->algo = $algo;

        return $this;
    }

    /**
     * Get the algorithm used to sign the token.
     */
    public function getAlgo(): string
    {
        return $this->algo;
    }

    /**
     * Set the secret used to sign the token.
     */
    public function setSecret(string $secret): self
    {
        $this->secret = $secret;

        return $this;
    }

    /**
     * Get the secret used to sign the token.
     */
    public function getSecret(): string
    {
        return $this->secret;
    }

    /**
     * Set the keys used to sign the token.
     */
    public function setKeys(array $keys): self
    {
        $this->keys = $keys;

        return $this;
    }

    /**
     * Get the array of keys used to sign tokens
     * with an asymmetric algorithm.
     */
    public function getKeys(): array
    {
        return $this->keys;
    }

    /**
     * Get the public key used to sign tokens
     * with an asymmetric algorithm.
     *
     * @return resource|string
     */
    public function getPublicKey()
    {
        $arrGet = new Get();
        return $arrGet($this->keys, 'public');
    }

    /**
     * Get the private key used to sign tokens
     * with an asymmetric algorithm.
     *
     * @return resource|string
     */
    public function getPrivateKey()
    {
        $arrGet = new Get();
        return $arrGet($this->keys, 'private');
    }

    /**
     * Get the passphrase used to sign tokens
     * with an asymmetric algorithm.
     */
    public function getPassphrase(): ?string
    {
        $arrGet = new Get();
        return $arrGet($this->keys, 'passphrase');
    }

    /**
     * Get the key used to sign the tokens.
     *
     * @return resource|string
     */
    protected function getSigningKey()
    {
        return $this->isAsymmetric()
            ? $this->getPrivateKey()
            : $this->getSecret();
    }

    /**
     * Get the key used to verify the tokens.
     *
     * @return resource|string
     */
    protected function getVerificationKey()
    {
        return $this->isAsymmetric()
            ? $this->getPublicKey()
            : $this->getSecret();
    }

    /**
     * Determine if the algorithm is asymmetric, and thus
     * requires a public/private key combo.
     */
    abstract protected function isAsymmetric(): bool;
}