<?php

namespace App\Http\Controllers;

use App\Models\Token;
use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Throwable;

class UserController extends Controller
{
    /**
     * Get the first 10 users.
     */
    public function index(): JsonResponse
    {
        try {
            $users = User::query()
                ->orderBy('id')
                ->limit(10)
                ->get();

            return $this->successResponse(
                data: $users,
                message: 'Lista de los 10 primeros usuarios.',
            );
        } catch (Throwable $exception) {
            return $this->exceptionResponse($exception);
        }
    }

    /**
     * Create a new user with a hashed password.
     */
    public function create(Request $request): JsonResponse
    {
        try {
            $data = $request->validate([
                'name' => ['required', 'string', 'max:255'],
                'email' => ['required', 'email', 'max:255', 'unique:users,email'],
                'password' => ['required', 'string', 'min:8'],
            ]);

            $user = User::create([
                'name' => $data['name'],
                'email' => $data['email'],
                'password' => Hash::make($data['password']),
            ]);

            return $this->successResponse(
                data: $user,
                message: 'Usuario creado correctamente.',
                status: 201,
            );
        } catch (Throwable $exception) {
            return $this->exceptionResponse($exception);
        }
    }

    /**
     * Authenticate a user and return a new session token.
     */
    public function login(Request $request): JsonResponse
    {
        try {
            $data = $request->validate([
                'email' => ['required', 'email', 'max:255'],
                'password' => ['required', 'string', 'min:8'],
            ]);

            $user = User::where('email', $data['email'])->first();

            if (! $user || ! Hash::check($data['password'], $user->password)) {
                return $this->errorResponse(
                    message: 'Credenciales incorrectas.',
                    status: 401,
                );
            }

            Token::where('user_id', $user->id)->delete();

            $token = hash('sha256', Str::random(64));

            Token::create([
                'user_id' => $user->id,
                'token' => $token,
            ]);

            return $this->successResponse(
                data: $token,
                message: 'Inicio de sesión exitoso.',
            );
        } catch (Throwable $exception) {
            return $this->exceptionResponse($exception);
        }
    }

    /**
     * Update the user's name using only the session token and the new name.
     */
    public function updateName(Request $request): JsonResponse
    {
        try {
            $data = $request->validate([
                'token' => ['required', 'string'],
                'name' => ['required', 'string', 'max:255'],
            ]);

            $tokenRecord = Token::with('user')
                ->where('token', $data['token'])
                ->first();

            if (! $tokenRecord || ! $tokenRecord->user) {
                return $this->errorResponse(
                    message: 'Token inválido.',
                    status: 401,
                );
            }

            $user = $tokenRecord->user;
            $user->update([
                'name' => $data['name'],
            ]);

            return $this->successResponse(
                data: $user->fresh(),
                message: 'Nombre actualizado correctamente.',
            );
        } catch (Throwable $exception) {
            return $this->exceptionResponse($exception);
        }
    }

    /**
     * Build a unified success JSON response.
     */
    private function successResponse(mixed $data = null, string $message = '', int $status = 200): JsonResponse
    {
        return response()->json([
            'success' => true,
            'message' => $message,
            'data' => $data,
        ], $status);
    }

    /**
     * Build a unified error JSON response.
     */
    private function errorResponse(string $message, int $status = 400): JsonResponse
    {
        return response()->json([
            'success' => false,
            'message' => $message,
            'data' => null,
        ], $status);
    }

    /**
     * Map a thrown exception to a unified JSON error response.
     */
    private function exceptionResponse(Throwable $exception): JsonResponse
    {
        $status = $exception instanceof ValidationException ? 422 : 500;

        return $this->errorResponse(
            message: $exception->getMessage(),
            status: $status,
        );
    }
}
