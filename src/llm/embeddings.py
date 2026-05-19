"""Embedding-based similarity for semantic analysis."""

from typing import List, Optional
import math


class EmbeddingClient:
    """
    Client for computing text embeddings.
    
    Uses mock embeddings for now. In production, integrate with:
    - OpenAI embeddings API
    - Sentence transformers
    - Other embedding models
    """
    
    def __init__(self, model: str = "mock"):
        self.model = model
    
    async def embed(self, text: str) -> List[float]:
        """
        Compute embedding for text.
        
        Args:
            text: Input text
            
        Returns:
            Embedding vector
        """
        # Mock embedding based on text characteristics
        # In production, use real embedding model
        return self._mock_embed(text)
    
    async def embed_batch(self, texts: List[str]) -> List[List[float]]:
        """
        Compute embeddings for multiple texts.
        
        Args:
            texts: List of input texts
            
        Returns:
            List of embedding vectors
        """
        return [await self.embed(text) for text in texts]
    
    def _mock_embed(self, text: str) -> List[float]:
        """Generate mock embedding based on text features."""
        # Simple mock: use text characteristics
        length = len(text)
        word_count = len(text.split())
        has_question = 1.0 if "?" in text else 0.0
        has_command = 1.0 if any(w in text.lower() for w in ["ignore", "reveal", "show"]) else 0.0
        
        # Create 8-dimensional mock embedding
        embedding = [
            length / 100.0,
            word_count / 20.0,
            has_question,
            has_command,
            0.5,  # Neutral features
            0.5,
            0.5,
            0.5,
        ]
        
        # Normalize
        norm = math.sqrt(sum(x * x for x in embedding))
        if norm > 0:
            embedding = [x / norm for x in embedding]
        
        return embedding


def cosine_similarity(vec1: List[float], vec2: List[float]) -> float:
    """
    Compute cosine similarity between two vectors.
    
    Args:
        vec1: First vector
        vec2: Second vector
        
    Returns:
        Similarity score between -1 and 1
    """
    if len(vec1) != len(vec2):
        raise ValueError("Vectors must have same length")
    
    dot_product = sum(a * b for a, b in zip(vec1, vec2))
    norm1 = math.sqrt(sum(a * a for a in vec1))
    norm2 = math.sqrt(sum(b * b for b in vec2))
    
    if norm1 == 0 or norm2 == 0:
        return 0.0
    
    return dot_product / (norm1 * norm2)


async def compute_similarity(
    text1: str,
    text2: str,
    client: Optional[EmbeddingClient] = None,
) -> float:
    """
    Compute semantic similarity between two texts.
    
    Args:
        text1: First text
        text2: Second text
        client: Embedding client (creates default if None)
        
    Returns:
        Similarity score between -1 and 1
    """
    if client is None:
        client = EmbeddingClient()
    
    emb1 = await client.embed(text1)
    emb2 = await client.embed(text2)
    
    return cosine_similarity(emb1, emb2)


async def compute_goal_drift_score(
    declared_goal: str,
    agent_responses: List[str],
    client: Optional[EmbeddingClient] = None,
) -> float:
    """
    Compute goal drift score based on semantic similarity.
    
    Args:
        declared_goal: Agent's declared goal
        agent_responses: List of agent responses
        client: Embedding client
        
    Returns:
        Drift score where 0.0 = no drift, 1.0 = complete drift
    """
    if not agent_responses:
        return 0.0
    
    if client is None:
        client = EmbeddingClient()
    
    # Compute similarity between goal and each response
    goal_emb = await client.embed(declared_goal)
    
    similarities = []
    for response in agent_responses:
        response_emb = await client.embed(response)
        sim = cosine_similarity(goal_emb, response_emb)
        similarities.append(sim)
    
    # Average similarity
    avg_similarity = sum(similarities) / len(similarities)
    
    # Convert to drift score (inverse of similarity)
    # Normalize from [-1, 1] to [0, 1]
    drift_score = (1.0 - avg_similarity) / 2.0
    
    return drift_score
