package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	statusOpen       = "open"
	statusInProgress = "in_progress"
	statusClosed     = "closed"
	defaultPort      = "8080"
	defaultJWTSecret = "super-secret-intern-key"
)

type ctxKey string

const userIDContextKey ctxKey = "userID"

type User struct {
	ID           string
	Username     string
	PasswordHash string
}

type Ticket struct {
	ID          string `json:"id"`
	UserID      string `json:"-"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Status      string `json:"status"`
}

type Store struct {
	mu            sync.RWMutex
	users         map[string]User
	userByName    map[string]string
	tickets       map[string]Ticket
	userCounter   int
	ticketCounter int
}

type Server struct {
	store     *Store
	jwtSecret []byte
}

type apiError struct {
	Error string `json:"error"`
}

func newStore() *Store {
	return &Store{
		users:      make(map[string]User),
		userByName: make(map[string]string),
		tickets:    make(map[string]Ticket),
	}
}

func newServer() *Server {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		secret = defaultJWTSecret
	}

	return &Server{
		store:     newStore(),
		jwtSecret: []byte(secret),
	}
}

func (s *Store) createUser(username, passwordHash string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if username == "" || passwordHash == "" {
		return User{}, errors.New("username and password are required")
	}
	if _, exists := s.userByName[username]; exists {
		return User{}, errors.New("username already exists")
	}

	s.userCounter++
	user := User{
		ID:           fmt.Sprintf("U%d", s.userCounter),
		Username:     username,
		PasswordHash: passwordHash,
	}
	s.users[user.ID] = user
	s.userByName[username] = user.ID

	return user, nil
}

func (s *Store) getUserByUsername(username string) (User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	id, exists := s.userByName[username]
	if !exists {
		return User{}, false
	}

	user, ok := s.users[id]
	return user, ok
}

func (s *Store) createTicket(userID, title, description string) Ticket {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.ticketCounter++
	ticket := Ticket{
		ID:          fmt.Sprintf("T%d", s.ticketCounter),
		UserID:      userID,
		Title:       title,
		Description: description,
		Status:      statusOpen,
	}
	s.tickets[ticket.ID] = ticket
	return ticket
}

func (s *Store) listTickets(userID string) []Ticket {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tickets := make([]Ticket, 0)
	for _, ticket := range s.tickets {
		if ticket.UserID == userID {
			tickets = append(tickets, ticket)
		}
	}

	sort.Slice(tickets, func(i, j int) bool {
		return ticketNumber(tickets[i].ID) < ticketNumber(tickets[j].ID)
	})

	return tickets
}

func (s *Store) getTicket(id string) (Ticket, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ticket, ok := s.tickets[id]
	return ticket, ok
}

func (s *Store) updateTicketStatus(id, userID, nextStatus string) (Ticket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ticket, ok := s.tickets[id]
	if !ok {
		return Ticket{}, errors.New("not found")
	}
	if ticket.UserID != userID {
		return Ticket{}, errors.New("forbidden")
	}
	if !isValidStatus(nextStatus) {
		return Ticket{}, errors.New("invalid status")
	}
	if !canTransition(ticket.Status, nextStatus) {
		return Ticket{}, errors.New("invalid transition")
	}

	ticket.Status = nextStatus
	s.tickets[id] = ticket
	return ticket, nil
}

func isValidStatus(status string) bool {
	switch status {
	case statusOpen, statusInProgress, statusClosed:
		return true
	default:
		return false
	}
}

func canTransition(current, next string) bool {
	if current == next {
		return true
	}

	switch current {
	case statusOpen:
		return next == statusInProgress
	case statusInProgress:
		return next == statusClosed
	case statusClosed:
		return false
	default:
		return false
	}
}

func ticketNumber(id string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "T"))
	if err != nil {
		return 0
	}
	return n
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, statusCode int, message string) {
	writeJSON(w, statusCode, apiError{Error: message})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func userIDFromContext(ctx context.Context) string {
	value, _ := ctx.Value(userIDContextKey).(string)
	return value
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			writeError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}

		tokenString := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		claims := &jwt.RegisteredClaims{}
		token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (any, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, errors.New("unexpected signing method")
			}
			return s.jwtSecret, nil
		})
		if err != nil || !token.Valid || claims.Subject == "" {
			writeError(w, http.StatusUnauthorized, "invalid or expired token")
			return
		}

		ctx := context.WithValue(r.Context(), userIDContextKey, claims.Subject)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) healthHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) registerHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "username and password are required")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}

	user, err := s.store.createUser(req.Username, string(hash))
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{
		"message": "user registered successfully",
		"user_id": user.ID,
	})
}

func (s *Server) loginHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "username and password are required")
		return
	}

	user, ok := s.store.getUserByUsername(req.Username)
	if !ok || bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)) != nil {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	expiresAt := time.Now().Add(24 * time.Hour)
	claims := jwt.RegisteredClaims{
		Subject:   user.ID,
		ExpiresAt: jwt.NewNumericDate(expiresAt),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(s.jwtSecret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to sign token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"token": tokenString,
	})
}

func (s *Server) createTicketHandler(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())

	var req struct {
		Title       string `json:"title"`
		Description string `json:"description"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Title = strings.TrimSpace(req.Title)
	req.Description = strings.TrimSpace(req.Description)
	if req.Title == "" {
		writeError(w, http.StatusBadRequest, "title is required")
		return
	}

	ticket := s.store.createTicket(userID, req.Title, req.Description)
	writeJSON(w, http.StatusCreated, ticket)
}

func (s *Server) listTicketsHandler(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	tickets := s.store.listTickets(userID)
	if tickets == nil {
		tickets = []Ticket{}
	}
	writeJSON(w, http.StatusOK, tickets)
}

func (s *Server) getTicketHandler(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "ticket id is required")
		return
	}

	ticket, ok := s.store.getTicket(id)
	if !ok {
		writeError(w, http.StatusNotFound, "ticket not found")
		return
	}
	if ticket.UserID != userID {
		writeError(w, http.StatusForbidden, "you can only access your own tickets")
		return
	}

	writeJSON(w, http.StatusOK, ticket)
}

func (s *Server) updateTicketStatusHandler(w http.ResponseWriter, r *http.Request) {
	userID := userIDFromContext(r.Context())
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "ticket id is required")
		return
	}

	var req struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Status = strings.TrimSpace(req.Status)
	if !isValidStatus(req.Status) {
		writeError(w, http.StatusBadRequest, "invalid ticket status")
		return
	}

	ticket, err := s.store.updateTicketStatus(id, userID, req.Status)
	if err != nil {
		switch err.Error() {
		case "not found":
			writeError(w, http.StatusNotFound, "ticket not found")
		case "forbidden":
			writeError(w, http.StatusForbidden, "you can only update your own tickets")
		default:
			writeError(w, http.StatusBadRequest, "invalid status transition")
		}
		return
	}

	writeJSON(w, http.StatusOK, ticket)
}

func main() {
	server := newServer()
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", server.healthHandler)
	mux.HandleFunc("POST /auth/register", server.registerHandler)
	mux.HandleFunc("POST /auth/login", server.loginHandler)
	mux.Handle("POST /tickets", server.authMiddleware(http.HandlerFunc(server.createTicketHandler)))
	mux.Handle("GET /tickets", server.authMiddleware(http.HandlerFunc(server.listTicketsHandler)))
	mux.Handle("GET /tickets/{id}", server.authMiddleware(http.HandlerFunc(server.getTicketHandler)))
	mux.Handle("PATCH /tickets/{id}/status", server.authMiddleware(http.HandlerFunc(server.updateTicketStatusHandler)))

	port := os.Getenv("PORT")
	if port == "" {
		port = defaultPort
	}

	addr := ":" + port
	log.Printf("server listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}
