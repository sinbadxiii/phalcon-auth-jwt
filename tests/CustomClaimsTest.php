<?php

namespace Sinbadxiii\PhalconAuthJWT\Tests;

use Mockery;
use Phalcon\Di\Di;
use Phalcon\Events\Manager as EventsManager;
use Phalcon\Http\Request;
use Sinbadxiii\PhalconAuth\Adapter\AdapterInterface;
use Sinbadxiii\PhalconAuth\AuthenticatableInterface;
use Sinbadxiii\PhalconAuth\Manager as AuthManager;
use Sinbadxiii\PhalconAuthJWT\Blacklist;
use Sinbadxiii\PhalconAuthJWT\Builder;
use Sinbadxiii\PhalconAuthJWT\Guard\JWTGuard;
use Sinbadxiii\PhalconAuthJWT\Http\Parser\Chains\AuthHeaders;
use Sinbadxiii\PhalconAuthJWT\Http\Parser\Parser;
use Sinbadxiii\PhalconAuthJWT\JWT;
use Sinbadxiii\PhalconAuthJWT\JWTSubject;
use Sinbadxiii\PhalconAuthJWT\Manager;
use Sinbadxiii\PhalconAuthJWT\Providers\JWT\Lcobucci;
use Sinbadxiii\PhalconAuthJWT\Providers\JWT\ProviderInterface;
use Sinbadxiii\PhalconAuthJWT\Token;

class CustomClaimsTest extends AbstractTestCase
{
    protected const SECRET = 'Str0ng!Secret#For$Tests%1234567890';
    protected const CREDENTIALS = ['email' => 'user@example.com', 'password' => 'secret'];

    protected JWT $jwt;
    protected JWTGuard $guard;
    protected AuthManager $auth;

    protected function makeProvider(): ProviderInterface
    {
        return new Lcobucci(self::SECRET, 'HS256', []);
    }

    public function setUp(): void
    {
        parent::setUp();

        $request = new Request();
        $di = new Di();
        $di->setShared('request', $request);
        Di::setDefault($di);

        $builder = (new Builder())->setTTL(60);

        $blacklist = Mockery::mock(Blacklist::class);
        $blacklist->shouldReceive('has')->andReturn(false);

        $manager = new Manager($this->makeProvider(), $blacklist, $builder);
        $manager->setBlacklistEnabled(false);

        $this->jwt = new JWT($builder, $manager, new Parser($request, [new AuthHeaders()]));

        $adapter = Mockery::mock(AdapterInterface::class);
        $adapter->shouldReceive('findFirstById')->with(42)->andReturn(new CustomClaimsTestUser());
        $adapter->shouldReceive('findFirstById')->andReturn(null);
        $adapter->shouldReceive('findFirstByCredentials')
            ->with(self::CREDENTIALS)
            ->andReturn(new CustomClaimsTestUser());
        $adapter->shouldReceive('validateCredentials')->andReturn(true);

        $this->guard = new JWTGuard($adapter, $this->jwt, $request, new EventsManager());

        $this->auth = new AuthManager();
        $this->auth->addGuard('jwt', $this->guard, true);
    }

    protected function payloadOf($token): array
    {
        return $this->jwt->setToken((string) $token)->payload()->toArray();
    }

    /**
     * Claims exactly as written in the JWT string, without the library decoding them.
     */
    protected function rawClaimsOf($token): array
    {
        $part = explode('.', (string) $token)[1];

        return json_decode(base64_decode(strtr($part, '-_', '+/')), true);
    }

    /** @test */
    public function itShouldAddArbitraryClaimsViaClaimsMethodOnAttempt()
    {
        $response = $this->auth
            ->claims(['foo' => 'bar', 'nested' => ['a' => 1]])
            ->attempt(self::CREDENTIALS);

        $jwt = $response->toResponse()['access_token'];

        $raw = $this->rawClaimsOf($jwt);
        $this->assertSame('bar', $raw['foo']);
        $this->assertSame(['a' => 1], $raw['nested']);
        $this->assertSame('user@example.com', $raw['email']);
        $this->assertSame('42', (string) $raw['sub']);

        $this->assertSame('bar', $this->jwt->setToken($jwt)->getClaim('foo'));
    }

    /** @test */
    public function itShouldAddArbitraryClaimsPassedToAttempt()
    {
        $response = $this->auth->attempt(self::CREDENTIALS, true, ['foo' => 'bar']);

        $this->assertSame('bar', $this->rawClaimsOf($response)['foo']);
    }

    /** @test */
    public function itShouldAddClaimsPassedToTokenById()
    {
        $token = $this->auth->tokenById(42, ['session_id' => 'abc-123']);

        $this->assertInstanceOf(Token::class, $token);
        $this->assertSame('abc-123', $this->rawClaimsOf($token)['session_id']);
        $this->assertSame('abc-123', $this->payloadOf($token)['session_id']);
    }

    /** @test */
    public function itShouldNotLeakPerTokenClaimsIntoNextToken()
    {
        $this->auth->tokenById(42, ['session_id' => 'abc-123']);

        $this->assertArrayNotHasKey('session_id', $this->rawClaimsOf($this->auth->tokenById(42)));
    }

    /** @test */
    public function itShouldOverrideClaimsSetViaClaimsMethod()
    {
        $token = $this->auth
            ->claims(['session_id' => 'old', 'device' => 'ios'])
            ->tokenById(42, ['session_id' => 'new']);

        $raw = $this->rawClaimsOf($token);
        $this->assertSame('new', $raw['session_id']);
        $this->assertSame('ios', $raw['device']);
    }

    /** @test */
    public function itShouldKeepIssuerOnEveryToken()
    {
        $this->auth->tokenById(42);

        $this->assertArrayHasKey('iss', $this->rawClaimsOf($this->auth->tokenById(42)));
    }

    /** @test */
    public function itShouldKeepCustomClaimsAfterRefresh()
    {
        $token = $this->auth->claims(['foo' => 'bar'])->tokenById(42, ['session_id' => 'abc-123']);

        $refreshed = $this->jwt->setToken($token)->refresh();

        $raw = $this->rawClaimsOf($refreshed);
        $this->assertSame('abc-123', $raw['session_id']);
        $this->assertSame('bar', $raw['foo']);
        $this->assertSame('user@example.com', $raw['email']);
    }

    /** @test */
    public function itShouldReturnNullForUnknownUser()
    {
        $this->assertNull($this->auth->tokenById(999, ['session_id' => 'abc-123']));
    }
}

class CustomClaimsTestUser implements JWTSubject, AuthenticatableInterface
{
    public function getAuthIdentifier()
    {
        return 42;
    }

    public function getAuthPassword(): string
    {
        return '';
    }

    public function getJWTIdentifier()
    {
        return 42;
    }

    public function getJWTCustomClaims()
    {
        return ['email' => 'user@example.com'];
    }
}
