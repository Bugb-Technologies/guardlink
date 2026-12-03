from flask import request, Response
from models.books_model import Book
from models.user_model import User
from app import vuln


def token_validator(header):
    return {"sub": "user"}


def get_by_title(book_title):
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response("unauthorised", 401)
    else:
        if vuln:  # Broken Object Level Authorization
            book = Book.query.filter_by(book_title=str(book_title)).first()
            if book:
                return Response(book.secret_content, 200)
            return Response("Book not found!", 404)
        else:
            user = User.query.filter_by(username=resp['sub']).first()
            book = Book.query.filter_by(user=user, book_title=str(book_title)).first()
            if book:
                return Response(book.secret_content, 200)
            return Response("Book not found!", 404)
