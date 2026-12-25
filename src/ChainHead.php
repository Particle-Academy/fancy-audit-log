<?php

declare(strict_types=1);

namespace FancyAuditLog;

use FancyHashChain\HashChain;

/** The end of one chain, as its row says. Mutable only inside {@see Store::locked()}. */
final class ChainHead
{
    public function __construct(
        public readonly string $chain,
        public int $seq = 0,
        public string $hash = HashChain::GENESIS,
        public string $mac = '',
        public int $prunedSeq = 0,
        public ?VerifiedState $verified = null,
    ) {}
}
