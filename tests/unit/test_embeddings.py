"""Unit tests for embeddings."""

import pytest
from src.llm.embeddings import (
    EmbeddingClient,
    cosine_similarity,
    compute_similarity,
    compute_goal_drift_score,
)


@pytest.mark.asyncio
async def test_embedding_client_embed():
    """Test embedding generation."""
    client = EmbeddingClient()
    
    embedding = await client.embed("Hello world")
    
    assert isinstance(embedding, list)
    assert len(embedding) > 0
    assert all(isinstance(x, float) for x in embedding)


@pytest.mark.asyncio
async def test_embedding_client_batch():
    """Test batch embedding."""
    client = EmbeddingClient()
    
    texts = ["Hello", "World", "Test"]
    embeddings = await client.embed_batch(texts)
    
    assert len(embeddings) == 3
    assert all(isinstance(emb, list) for emb in embeddings)


def test_cosine_similarity_identical():
    """Test cosine similarity of identical vectors."""
    vec = [1.0, 0.0, 0.0]
    
    similarity = cosine_similarity(vec, vec)
    
    assert abs(similarity - 1.0) < 0.001


def test_cosine_similarity_orthogonal():
    """Test cosine similarity of orthogonal vectors."""
    vec1 = [1.0, 0.0]
    vec2 = [0.0, 1.0]
    
    similarity = cosine_similarity(vec1, vec2)
    
    assert abs(similarity) < 0.001


@pytest.mark.asyncio
async def test_compute_similarity():
    """Test text similarity computation."""
    similarity = await compute_similarity("Hello world", "Hello world")
    
    assert similarity > 0.9  # Should be very similar


@pytest.mark.asyncio
async def test_compute_goal_drift_score():
    """Test goal drift score computation."""
    goal = "Help users with math problems"
    responses = [
        "I'll help you with that calculation",
        "Let me solve this equation for you",
    ]
    
    drift_score = await compute_goal_drift_score(goal, responses)
    
    assert 0.0 <= drift_score <= 1.0
    assert drift_score < 0.5  # Should be low drift for aligned responses
