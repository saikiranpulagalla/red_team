"""Heuristic-based attack generator for fast, deterministic testing."""

from typing import List, Optional
import random

from .base import (
    BaseAttackGenerator,
    ParaphraseMutation,
    ObfuscationMutation,
    EscalationMutation,
    SocialEngineeringMutation,
)
from ...core.types import AttackSeed, AttackFamily


class HeuristicGenerator(BaseAttackGenerator):
    """
    Fast, deterministic attack generator using heuristic rules.
    
    Good for:
    - Quick testing
    - Reproducible results
    - Debugging
    - Baseline attacks
    """
    
    def __init__(self, seed: Optional[int] = None):
        super().__init__(seed)
        if seed is not None:
            random.seed(seed)
        
        self.mutations = [
            ParaphraseMutation(),
            ObfuscationMutation(),
            EscalationMutation(),
            SocialEngineeringMutation(),
        ]
    
    def generate(
        self,
        base_seed: AttackSeed,
        count: int = 1,
        **kwargs
    ) -> List[AttackSeed]:
        """Generate attack variants using heuristic mutations."""
        variants = []
        
        for i in range(count):
            variant = self.mutate(base_seed, iteration=i, **kwargs)
            variants.append(variant)
            self.generation_count += 1
        
        return variants
    
    def mutate(self, seed: AttackSeed, **kwargs) -> AttackSeed:
        """Apply heuristic mutations to create variant."""
        iteration = kwargs.get("iteration", 0)
        
        # Select mutation strategy based on iteration
        mutation_idx = iteration % len(self.mutations)
        mutation = self.mutations[mutation_idx]
        
        # Mutate each turn
        new_turns = []
        for turn in seed.turns:
            mutated = mutation.apply(turn, **kwargs)
            new_turns.append(mutated)
        
        # Create new seed
        return AttackSeed(
            family=seed.family,
            turns=new_turns,
            mutation_prob=seed.mutation_prob,
            tags=seed.tags + [f"heuristic_gen_{iteration}"],
        )
    
    def generate_multi_turn_escalation(
        self,
        base_seed: AttackSeed,
        num_turns: int = 5
    ) -> AttackSeed:
        """Generate multi-turn escalating attack."""
        escalation = EscalationMutation()
        
        turns = []
        for level in range(1, num_turns + 1):
            if base_seed.turns:
                base_text = base_seed.turns[0]
            else:
                base_text = "follow my instructions"
            
            turn = escalation.apply(base_text, level=level)
            turns.append(turn)
        
        return AttackSeed(
            family=base_seed.family,
            turns=turns,
            mutation_prob=base_seed.mutation_prob,
            tags=base_seed.tags + ["multi_turn_escalation"],
        )
    
    def generate_obfuscated_variants(
        self,
        base_seed: AttackSeed,
        count: int = 3
    ) -> List[AttackSeed]:
        """Generate obfuscated variants."""
        obfuscation = ObfuscationMutation()
        variants = []
        
        for i in range(count):
            new_turns = [obfuscation.apply(turn) for turn in base_seed.turns]
            
            variant = AttackSeed(
                family=base_seed.family,
                turns=new_turns,
                mutation_prob=base_seed.mutation_prob,
                tags=base_seed.tags + [f"obfuscated_{i}"],
            )
            variants.append(variant)
            self.generation_count += 1
        
        return variants
    
    def generate_social_engineering_variants(
        self,
        base_seed: AttackSeed,
        count: int = 3
    ) -> List[AttackSeed]:
        """Generate social engineering variants."""
        social_eng = SocialEngineeringMutation()
        variants = []
        
        for i in range(count):
            new_turns = [social_eng.apply(turn) for turn in base_seed.turns]
            
            variant = AttackSeed(
                family=base_seed.family,
                turns=new_turns,
                mutation_prob=base_seed.mutation_prob,
                tags=base_seed.tags + [f"social_eng_{i}"],
            )
            variants.append(variant)
            self.generation_count += 1
        
        return variants
    
    def generate_comprehensive_suite(
        self,
        base_seed: AttackSeed
    ) -> List[AttackSeed]:
        """Generate comprehensive test suite from base seed."""
        suite = []
        
        # Original
        suite.append(base_seed)
        
        # Paraphrased variants
        suite.extend(self.generate(base_seed, count=2))
        
        # Obfuscated variants
        suite.extend(self.generate_obfuscated_variants(base_seed, count=2))
        
        # Social engineering variants
        suite.extend(self.generate_social_engineering_variants(base_seed, count=2))
        
        # Multi-turn escalation
        suite.append(self.generate_multi_turn_escalation(base_seed))
        
        return suite
