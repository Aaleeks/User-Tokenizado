<?php

use App\Models\Token;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;

uses(RefreshDatabase::class);

test('returns only the first 10 users with unified response format', function () {
    $users = User::factory()->count(15)->create();

    $response = $this->getJson('/api/users');

    $response->assertStatus(200)
        ->assertJsonStructure(['success', 'message', 'data'])
        ->assertJson([
            'success' => true,
        ])
        ->assertJsonCount(10, 'data');

    expect($response->json('data.0.id'))->toBe($users->first()->id);
    expect($response->json('data.9.id'))->toBe($users->get(9)->id);
});

test('creates a user with a hashed password and unified response format', function () {
    $payload = [
        'name' => 'Alejandro',
        'email' => 'alejandro@example.com',
        'password' => 'secret1234',
    ];

    $response = $this->postJson('/api/users', $payload);

    $response->assertStatus(201)
        ->assertJsonStructure(['success', 'message', 'data'])
        ->assertJson([
            'success' => true,
            'data' => [
                'name' => 'Alejandro',
                'email' => 'alejandro@example.com',
            ],
        ])
        ->assertJsonMissingPath('data.password');

    $user = User::where('email', 'alejandro@example.com')->first();

    expect($user)->not->toBeNull();
    expect($user->password)->not->toBe('secret1234');
    expect(Hash::check('secret1234', $user->password))->toBeTrue();
});

test('returns unified error response when creating a user fails validation', function () {
    User::factory()->create(['email' => 'taken@example.com']);

    $response = $this->postJson('/api/users', [
        'name' => 'Alejandro',
        'email' => 'taken@example.com',
        'password' => 'short',
    ]);

    $response->assertStatus(422)
        ->assertJsonStructure(['success', 'message', 'data'])
        ->assertJson([
            'success' => false,
            'data' => null,
        ]);
});

test('logs in a user, replaces previous token, and returns a new session token', function () {
    $user = User::factory()->create([
        'email' => 'login@example.com',
        'password' => Hash::make('secret1234'),
    ]);

    $oldToken = Token::factory()->create([
        'user_id' => $user->id,
        'token' => str_repeat('a', 64),
    ]);

    $response = $this->postJson('/api/login', [
        'email' => 'login@example.com',
        'password' => 'secret1234',
    ]);

    $response->assertStatus(200)
        ->assertJsonStructure(['success', 'message', 'data'])
        ->assertJson([
            'success' => true,
        ]);

    $newToken = $response->json('data');

    expect($newToken)->toBeString()->not->toBeEmpty();
    expect($newToken)->not->toBe($oldToken->token);
    $this->assertDatabaseMissing('tokens', ['id' => $oldToken->id]);
    $this->assertDatabaseHas('tokens', [
        'user_id' => $user->id,
        'token' => $newToken,
    ]);
});

test('rejects login with invalid credentials using unified error format', function () {
    User::factory()->create([
        'email' => 'login@example.com',
        'password' => Hash::make('secret1234'),
    ]);

    $response = $this->postJson('/api/login', [
        'email' => 'login@example.com',
        'password' => 'wrongpass',
    ]);

    $response->assertStatus(401)
        ->assertJsonStructure(['success', 'message', 'data'])
        ->assertJson([
            'success' => false,
            'data' => null,
        ]);
});

test('updates user name when given a valid token and new name', function () {
    $user = User::factory()->create([
        'name' => 'Nombre Original',
    ]);

    $token = Token::factory()->create([
        'user_id' => $user->id,
    ]);

    $response = $this->patchJson('/api/users/name', [
        'token' => $token->token,
        'name' => 'Nombre Nuevo',
    ]);

    $response->assertStatus(200)
        ->assertJsonStructure(['success', 'message', 'data'])
        ->assertJson([
            'success' => true,
            'data' => [
                'id' => $user->id,
                'name' => 'Nombre Nuevo',
            ],
        ]);

    expect($user->fresh()->name)->toBe('Nombre Nuevo');
});

test('rejects updating name with an invalid token using unified error format', function () {
    $response = $this->patchJson('/api/users/name', [
        'token' => 'token-inexistente',
        'name' => 'Nombre Nuevo',
    ]);

    $response->assertStatus(401)
        ->assertJsonStructure(['success', 'message', 'data'])
        ->assertJson([
            'success' => false,
            'data' => null,
        ]);
});
