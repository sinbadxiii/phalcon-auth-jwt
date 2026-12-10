<?php

namespace Sinbadxiii\PhalconAuthJWT\Tests;

use Mockery;
use Sinbadxiii\PhalconAuthJWT\Blacklist;
use Sinbadxiii\PhalconAuthJWT\Claims\Collection;
use Sinbadxiii\PhalconAuthJWT\Claims\Expiration;
use Sinbadxiii\PhalconAuthJWT\Claims\JwtId;
use Sinbadxiii\PhalconAuthJWT\Payload;
use Sinbadxiii\PhalconAuthJWT\Providers\Storage\StorageInterface;

class BlacklistTest extends AbstractTestCase
{
    protected $storage;

    protected Blacklist $blacklist;

    public function setUp(): void
    {
        parent::setUp();

        $this->storage = Mockery::mock(StorageInterface::class);
        $this->blacklist = new Blacklist($this->storage);
    }

    protected function payload(?int $exp = null): Payload
    {
        $claims = [new JwtId('foo')];

        if ($exp !== null) {
            $claims[] = new Expiration($exp);
        }

        return new Payload(new Collection($claims));
    }

    /** @test */
    public function itShouldAddATokenToTheBlacklistWithAnIntegerTtl()
    {
        $this->storage->shouldReceive('has')->with('foo')->once()->andReturn(false);
        $this->storage->shouldReceive('add')->once()->withArgs(function ($key, $value, $ttl) {
            return $key === 'foo'
                && $value === [Blacklist::VALID_UNTIL => $this->testNowTimestamp]
                && is_int($ttl)
                && $ttl >= 3600
                && $ttl <= 3601;
        });

        $this->blacklist->add($this->payload($this->testNowTimestamp + 3600));
    }

    /** @test */
    public function itShouldAddATokenToTheBlacklistUntilTheGracePeriodEnds()
    {
        $this->storage->shouldReceive('has')->with('foo')->once()->andReturn(false);
        $this->storage->shouldReceive('add')->once()->withArgs(function ($key, $value, $ttl) {
            return $value === [Blacklist::VALID_UNTIL => $this->testNowTimestamp + 30];
        });

        $this->blacklist->setGracePeriod(30)->add($this->payload($this->testNowTimestamp + 3600));
    }

    /** @test */
    public function itShouldNotAddATokenThatIsAlreadyBlacklisted()
    {
        $this->storage->shouldReceive('has')->with('foo')->once()->andReturn(true);
        $this->storage->shouldNotReceive('add');
        $this->storage->shouldNotReceive('forever');

        $this->blacklist->add($this->payload($this->testNowTimestamp + 3600));
    }

    /** @test */
    public function itShouldAddATokenWithoutExpirationForever()
    {
        $this->storage->shouldReceive('forever')->with('foo', Blacklist::FOREVER)->once();
        $this->storage->shouldNotReceive('add');

        $this->blacklist->add($this->payload());
    }
}
